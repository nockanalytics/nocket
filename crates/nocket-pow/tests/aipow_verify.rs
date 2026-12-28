use nocket_pow::{
    encode_header_pack, verify_header_pack, verify_page, BigNum, Digest, PackError, ProofKind,
    Target, VerifyError, Work,
};

const MAINNET_205500: &[u8] = include_bytes!("fixtures/mainnet_aipow_205500.jam");
const MAINNET_205501: &[u8] = include_bytes!("fixtures/mainnet_aipow_205501.jam");

#[test]
fn mainnet_205500_and_205501_verify_and_match_all_13_canonical_header_fields() {
    let h0 = verify_page(MAINNET_205500)
        .ok()
        .unwrap_or_else(|| panic!("mainnet 205500 failed verify_page"));
    let h1 = verify_page(MAINNET_205501)
        .ok()
        .unwrap_or_else(|| panic!("mainnet 205501 failed verify_page"));

    // Expected values independently computed from upstream nock_tip5 over mainnet pages #205,500 and #205,501.
    assert_eq!(h0.version(), 1);
    assert_eq!(
        h0.block_id(),
        Digest::from_belts([
            18446034208339442169,
            14541403618810877209,
            6181742739469330728,
            6242694846543820950,
            2668233023860752199,
        ])
        .ok()
        .unwrap_or_else(|| panic!("valid belts"))
    );
    assert_eq!(
        h0.block_id().to_base58(),
        "2qiNuGaB6nQ4v1dTBrpmsjXiSVsrJEy35pRwemXP9MqcWiCJQKLkGRc"
    );
    assert_eq!(
        h0.parent(),
        Digest::from_belts([
            1896783709170410985,
            11642449206730472862,
            5136598525333002516,
            5317123366349846878,
            10017518619799486391,
        ])
        .ok()
        .unwrap_or_else(|| panic!("valid belts"))
    );
    assert_eq!(
        h0.block_commitment(),
        Digest::from_belts([
            3182940773461014226,
            8804221978789623590,
            11880632353821910619,
            6005527717747135825,
            15914073890256474803,
        ])
        .ok()
        .unwrap_or_else(|| panic!("valid belts"))
    );
    assert_eq!(
        h0.tx_ids_root(),
        Digest::from_belts([
            1730770831742798981,
            2676322185709933211,
            8329210750824781744,
            16756092452590401876,
            3547445316740171466,
        ])
        .ok()
        .unwrap_or_else(|| panic!("valid belts"))
    );
    assert_eq!(
        h0.coinbase_root(),
        Digest::from_belts([
            8810478815816988929,
            11038914872631779827,
            1587100189372161633,
            16743782569855210928,
            4690118342539860866,
        ])
        .ok()
        .unwrap_or_else(|| panic!("valid belts"))
    );
    assert_eq!(h0.height(), 205_500);
    assert_eq!(h0.timestamp(), 9_223_372_093_658_864_228);
    assert_eq!(h0.epoch_counter(), 1884);
    assert_eq!(
        h0.target(),
        &Target::new(
            BigNum::from_le_bytes(&[
                38, 38, 244, 26, 190, 4, 41, 244, 106, 186, 36, 111, 253, 22, 198, 250, 81, 21,
                123, 242, 245, 236, 168,
            ])
            .ok()
            .unwrap_or_else(|| panic!("canonical target"))
        )
    );
    assert_eq!(
        h0.accumulated_work(),
        &Work::new(
            BigNum::from_le_bytes(&[27, 117, 3, 109, 7, 153, 98, 213, 3])
                .ok()
                .unwrap_or_else(|| panic!("canonical work"))
        )
    );
    assert_eq!(h0.msg(), &[] as &[u8]);
    assert_eq!(h0.pow_kind(), ProofKind::AiPow);

    // Block #205,501: all 13 getters + exact parent link to #205,500
    assert_eq!(h1.version(), 1);
    assert_eq!(
        h1.block_id(),
        Digest::from_belts([
            17906119728634204013,
            15853276189863295322,
            1605740221727462552,
            14195393329909181212,
            11833922128156453844,
        ])
        .ok()
        .unwrap_or_else(|| panic!("valid belts"))
    );
    assert_eq!(
        h1.block_id().to_base58(),
        "9AHc8XiSUrAfwc2MEHUzCLjErz1MVWuYyp34JEZ7Z8dU4f48ukAw3xr"
    );
    assert_eq!(h1.parent(), h0.block_id());
    assert_eq!(
        h1.block_commitment(),
        Digest::from_belts([
            12522084138965835843,
            9193828013703417240,
            7687373199775185755,
            10288264431314054846,
            14912720392636877532,
        ])
        .ok()
        .unwrap_or_else(|| panic!("valid belts"))
    );
    assert_eq!(
        h1.tx_ids_root(),
        Digest::from_belts([
            1730770831742798981,
            2676322185709933211,
            8329210750824781744,
            16756092452590401876,
            3547445316740171466,
        ])
        .ok()
        .unwrap_or_else(|| panic!("valid belts"))
    );
    assert_eq!(
        h1.coinbase_root(),
        Digest::from_belts([
            8883170934978869816,
            15639543009162888227,
            8055463830194915612,
            407926634844275309,
            2761078285437432024,
        ])
        .ok()
        .unwrap_or_else(|| panic!("valid belts"))
    );
    assert_eq!(h1.height(), 205_501);
    assert_eq!(h1.timestamp(), 9_223_372_093_658_864_332);
    assert_eq!(h1.epoch_counter(), 1885);
    assert_eq!(
        h1.target(),
        &Target::new(
            BigNum::from_le_bytes(&[
                71, 3, 244, 172, 142, 75, 220, 17, 37, 201, 150, 66, 235, 7, 19, 181, 53, 104, 163,
                15, 113, 162, 170,
            ])
            .ok()
            .unwrap_or_else(|| panic!("canonical target"))
        )
    );
    assert_eq!(
        h1.accumulated_work(),
        &Work::new(
            BigNum::from_le_bytes(&[221, 89, 21, 227, 21, 92, 100, 213, 3])
                .ok()
                .unwrap_or_else(|| panic!("canonical work"))
        )
    );
    assert_eq!(h1.msg(), &[] as &[u8]);
    assert_eq!(h1.pow_kind(), ProofKind::AiPow);
}

#[test]
fn public_page_and_pack_fail_closed_on_malformed_inputs() {
    assert!(matches!(verify_page(&[]), Err(VerifyError::JamDecode(_))));
    assert_eq!(encode_header_pack(&[]), Err(PackError::EmptyEntries));
    assert_eq!(
        verify_header_pack(b"NPK1\x00\x00\x00\x00", None),
        Err(VerifyError::EmptyPack)
    );
    assert!(matches!(
        verify_header_pack(b"BAD!\x01\x00\x00\x00", None),
        Err(VerifyError::InvalidPackFormat(_))
    ));
    // Declared entry count of u32::MAX on an 8-byte buffer must fail closed without OOM.
    assert!(matches!(
        verify_header_pack(b"NPK1\xff\xff\xff\xff", None),
        Err(VerifyError::InvalidPackFormat(_))
    ));
}
