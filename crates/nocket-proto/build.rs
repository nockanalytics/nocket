const PROTO_FILES: &[&str] = &[
    "proto/nockchain/common/v1/primitives.proto",
    "proto/nockchain/common/v1/pagination.proto",
    "proto/nockchain/common/v1/blockchain.proto",
    "proto/nockchain/common/v2/blockchain.proto",
    "proto/nockchain/public/v2/nockchain.proto",
];

const BOXED_PATHS: &[&str] = &[
    ".nockchain.common.v2.Note.note_version.legacy",
    ".nockchain.common.v2.Spend.spend_kind.legacy",
    ".nockchain.common.v2.Spend.spend_kind.witness",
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
        let mut builder = tonic_prost_build::configure()
            .build_client(true)
            .build_server(true)
            .build_transport(false);
        for path in BOXED_PATHS {
            builder = builder.boxed(path);
        }
        builder.compile_protos(PROTO_FILES, &["proto"])?;
    }

    #[cfg(not(feature = "native-tonic"))]
    {
        let mut config = prost_build::Config::new();
        for path in BOXED_PATHS {
            config.boxed(path);
        }
        config.compile_protos(PROTO_FILES, &["proto"])?;
    }

    Ok(())
}
