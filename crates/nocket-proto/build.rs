const PROTO_FILES: &[&str] = &[
    "proto/nockchain/common/v1/primitives.proto",
    "proto/nockchain/common/v1/pagination.proto",
    "proto/nockchain/common/v1/blockchain.proto",
    "proto/nockchain/common/v2/blockchain.proto",
    "proto/nockchain/public/v2/nockchain.proto",
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-env-changed=PROTOC");
    println!("cargo:rerun-if-env-changed=PATH");
    println!("cargo:rerun-if-changed=proto");
    for proto_file in PROTO_FILES {
        println!("cargo:rerun-if-changed={proto_file}");
    }

    #[cfg(feature = "native-tonic")]
    {
        tonic_prost_build::configure()
            .build_client(true)
            .build_server(true)
            .build_transport(false)
            .compile_protos(PROTO_FILES, &["proto"])?;
    }

    #[cfg(not(feature = "native-tonic"))]
    {
        prost_build::Config::new().compile_protos(PROTO_FILES, &["proto"])?;
    }

    Ok(())
}
