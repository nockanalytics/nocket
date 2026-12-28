//! Opt-in live mainnet multi-RPC smoke tests over real TLS (`rustls` + Mozilla `webpki-roots`).
//!
//! Run manually with:
//! `cargo test -p nocket-proxy --test live_mainnet --locked -- --ignored --nocapture`

use std::sync::Arc;

use nocket_core::quorum::UpstreamId;
use nocket_core::rpc::BlockSelector;
use nocket_proto::common::v1 as pb_v1;
use nocket_proto::public::v2 as pb_pub;
use nocket_proto::public::v2::nockchain_block_service_client::NockchainBlockServiceClient;
use nocket_proxy::config::VaneConfig;
use nocket_proxy::driver::VaneDriver;
use nocket_proxy::server::VerifyingProxyServer;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tonic::transport::Endpoint;

fn must<T, E: std::fmt::Display>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e}"),
    }
}

#[tokio::test]
#[ignore = "requires live internet access to mainnet gRPC endpoints"]
async fn live_mainnet_two_of_two_status_and_block_verified() {
    let config = must(VaneConfig::default_mainnet(), "default mainnet config");
    let driver = must(
        VaneDriver::new(config, 1),
        "construct live mainnet VaneDriver",
    );

    let status = must(driver.status().await, "live 2/2 status");
    assert_eq!(status.agreeing, vec![UpstreamId(0), UpstreamId(1)]);
    assert!(status.value.current_height > 0);

    let target_block = match status.value.blocks.first() {
        Some(b) => b,
        None => panic!("expected at least one recent block from live mainnet GetBlocks"),
    };
    let details = must(
        driver
            .block(BlockSelector::Height(target_block.height))
            .await,
        "live 2/2 block details",
    );
    assert_eq!(details.agreeing, vec![UpstreamId(0), UpstreamId(1)]);
    assert_eq!(details.value.height, target_block.height);
    assert_eq!(details.value.block_id, target_block.block_id);
}

#[tokio::test]
#[ignore = "requires live internet access to mainnet gRPC endpoints"]
async fn live_mainnet_local_verifying_proxy_serves_verified_blocks_and_details() {
    let config = must(VaneConfig::default_mainnet(), "default mainnet config");
    let driver = Arc::new(must(
        VaneDriver::new(config, 42),
        "construct live mainnet VaneDriver",
    ));
    let proxy = VerifyingProxyServer::new(driver);

    let listener = must(TcpListener::bind("127.0.0.1:0").await, "bind local proxy");
    let addr = must(listener.local_addr(), "local proxy addr");
    let (tx_stop, rx_stop) = oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        let _ = proxy
            .serve_with_incoming_shutdown(listener, async {
                let _ = rx_stop.await;
            })
            .await;
    });

    let channel = must(
        must(
            Endpoint::from_shared(format!("http://{addr}")),
            "parse local proxy uri",
        )
        .connect()
        .await,
        "connect local verifying proxy",
    );
    let mut client = NockchainBlockServiceClient::new(channel);

    let blocks_resp = must(
        client
            .get_blocks(pb_pub::GetBlocksRequest {
                page: Some(pb_v1::PageRequest {
                    client_page_items_limit: 3,
                    page_token: String::new(),
                    max_bytes: 0,
                }),
            })
            .await,
        "proxy get_blocks",
    )
    .into_inner();

    let blocks_data = match blocks_resp.result {
        Some(pb_pub::get_blocks_response::Result::Blocks(b)) => b,
        other => panic!("expected verified blocks from proxy, got {other:?}"),
    };
    assert!(blocks_data.current_height > 0);
    let first = match blocks_data.blocks.first() {
        Some(b) => b,
        None => panic!("expected at least one block"),
    };

    let det_resp = must(
        client
            .get_block_details(pb_pub::GetBlockDetailsRequest {
                selector: Some(pb_pub::get_block_details_request::Selector::Height(
                    first.height,
                )),
            })
            .await,
        "proxy get_block_details",
    )
    .into_inner();
    let det = match det_resp.result {
        Some(pb_pub::get_block_details_response::Result::Details(d)) => d,
        other => panic!("expected verified block details, got {other:?}"),
    };
    assert_eq!(det.height, first.height);
    assert_eq!(det.block_id, first.block_id);

    let _ = tx_stop.send(());
    let _ = server_task.await;
}
