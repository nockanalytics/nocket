#![cfg(feature = "native-tonic")]

use nocket_proto::public::v2::nockchain_block_service_client::NockchainBlockServiceClient;
use nocket_proto::public::v2::nockchain_block_service_server::{
    NockchainBlockService, NockchainBlockServiceServer,
};
use nocket_proto::public::v2::nockchain_service_client::NockchainServiceClient;
use nocket_proto::public::v2::nockchain_service_server::{
    NockchainService, NockchainServiceServer,
};
use nocket_proto::public::v2::{
    GetBlockDetailsRequest, GetBlockDetailsResponse, GetBlocksRequest, GetBlocksResponse,
    GetTransactionBlockRequest, GetTransactionBlockResponse, GetTransactionDetailsRequest,
    GetTransactionDetailsResponse, TransactionAcceptedRequest, TransactionAcceptedResponse,
    WalletGetBalanceRequest, WalletGetBalanceResponse, WalletSendTransactionRequest,
    WalletSendTransactionResponse,
};
use tonic::{Request, Response, Status};

struct StubNockchainService;

#[tonic::async_trait]
impl NockchainService for StubNockchainService {
    async fn wallet_get_balance(
        &self,
        _request: Request<WalletGetBalanceRequest>,
    ) -> Result<Response<WalletGetBalanceResponse>, Status> {
        Err(Status::unimplemented("stub"))
    }

    async fn wallet_send_transaction(
        &self,
        _request: Request<WalletSendTransactionRequest>,
    ) -> Result<Response<WalletSendTransactionResponse>, Status> {
        Err(Status::unimplemented("stub"))
    }

    async fn transaction_accepted(
        &self,
        _request: Request<TransactionAcceptedRequest>,
    ) -> Result<Response<TransactionAcceptedResponse>, Status> {
        Err(Status::unimplemented("stub"))
    }
}

struct StubBlockService;

#[tonic::async_trait]
impl NockchainBlockService for StubBlockService {
    async fn get_blocks(
        &self,
        _request: Request<GetBlocksRequest>,
    ) -> Result<Response<GetBlocksResponse>, Status> {
        Err(Status::unimplemented("stub"))
    }

    async fn get_block_details(
        &self,
        _request: Request<GetBlockDetailsRequest>,
    ) -> Result<Response<GetBlockDetailsResponse>, Status> {
        Err(Status::unimplemented("stub"))
    }

    async fn get_transaction_block(
        &self,
        _request: Request<GetTransactionBlockRequest>,
    ) -> Result<Response<GetTransactionBlockResponse>, Status> {
        Err(Status::unimplemented("stub"))
    }

    async fn get_transaction_details(
        &self,
        _request: Request<GetTransactionDetailsRequest>,
    ) -> Result<Response<GetTransactionDetailsResponse>, Status> {
        Err(Status::unimplemented("stub"))
    }
}

#[allow(dead_code)]
async fn assert_client_methods_compile<T>(
    mut nockchain: NockchainServiceClient<T>,
    mut blocks: NockchainBlockServiceClient<T>,
) where
    T: tonic::client::GrpcService<tonic::body::Body>,
    T::Error: Into<tonic::codegen::StdError>,
    T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
    <T::ResponseBody as tonic::codegen::Body>::Error: Into<tonic::codegen::StdError> + Send,
{
    let _: Result<Response<WalletGetBalanceResponse>, Status> = nockchain
        .wallet_get_balance(WalletGetBalanceRequest::default())
        .await;
    let _: Result<Response<WalletSendTransactionResponse>, Status> = nockchain
        .wallet_send_transaction(WalletSendTransactionRequest::default())
        .await;
    let _: Result<Response<TransactionAcceptedResponse>, Status> = nockchain
        .transaction_accepted(TransactionAcceptedRequest::default())
        .await;
    let _: Result<Response<GetBlocksResponse>, Status> =
        blocks.get_blocks(GetBlocksRequest::default()).await;
    let _: Result<Response<GetBlockDetailsResponse>, Status> = blocks
        .get_block_details(GetBlockDetailsRequest::default())
        .await;
    let _: Result<Response<GetTransactionBlockResponse>, Status> = blocks
        .get_transaction_block(GetTransactionBlockRequest::default())
        .await;
    let _: Result<Response<GetTransactionDetailsResponse>, Status> = blocks
        .get_transaction_details(GetTransactionDetailsRequest::default())
        .await;
}

#[test]
fn pins_all_seven_allowlisted_rpc_client_and_server_stubs() {
    use nocket_proto::rpc_paths;

    let _svc = NockchainServiceServer::new(StubNockchainService);
    let _blk = NockchainBlockServiceServer::new(StubBlockService);
    let svc_name =
        <NockchainServiceServer<StubNockchainService> as tonic::server::NamedService>::NAME;
    let blk_name =
        <NockchainBlockServiceServer<StubBlockService> as tonic::server::NamedService>::NAME;

    assert_eq!(svc_name, "nockchain.public.v2.NockchainService");
    assert_eq!(blk_name, "nockchain.public.v2.NockchainBlockService");

    assert_eq!(
        rpc_paths::WALLET_GET_BALANCE,
        format!("/{svc_name}/WalletGetBalance")
    );
    assert_eq!(
        rpc_paths::WALLET_SEND_TRANSACTION,
        format!("/{svc_name}/WalletSendTransaction")
    );
    assert_eq!(
        rpc_paths::TRANSACTION_ACCEPTED,
        format!("/{svc_name}/TransactionAccepted")
    );
    assert_eq!(rpc_paths::GET_BLOCKS, format!("/{blk_name}/GetBlocks"));
    assert_eq!(
        rpc_paths::GET_BLOCK_DETAILS,
        format!("/{blk_name}/GetBlockDetails")
    );
    assert_eq!(
        rpc_paths::GET_TRANSACTION_BLOCK,
        format!("/{blk_name}/GetTransactionBlock")
    );
    assert_eq!(
        rpc_paths::GET_TRANSACTION_DETAILS,
        format!("/{blk_name}/GetTransactionDetails")
    );
}
