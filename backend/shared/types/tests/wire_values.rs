//! Freezes every wire value. A failure here means a breaking contract change.

use sentinella_types::{event::*, finding::*, remediation::*, service::*};

macro_rules! assert_wire {
    ($ty:ty, $expected:expr) => {
        let names: Vec<_> = <$ty>::ALL.iter().map(|v| v.as_str()).collect();
        assert_eq!(names, $expected);
        for v in <$ty>::ALL {
            assert_eq!(serde_json::to_value(v).unwrap(), v.as_str());
            assert_eq!(v.as_str().parse::<$ty>().unwrap(), *v);
        }
        assert!("nope".parse::<$ty>().is_err());
    };
}

#[test]
fn wire_values_are_frozen() {
    assert_wire!(
        State,
        [
            "discovered",
            "staged",
            "hybrid",
            "pqc_preferred",
            "classical_deprecated"
        ]
    );
    assert_wire!(RemediationClass, ["interposer", "proxy", "plan"]);
    assert_wire!(PlanStatus, ["open", "in_progress", "done"]);
    assert_wire!(
        Primitive,
        [
            "rsa",
            "dsa",
            "dh",
            "ecdh",
            "ecdsa",
            "ec",
            "x25519",
            "ed25519",
            "ml_kem",
            "ml_dsa",
            "x25519_mlkem768"
        ]
    );
    assert_wire!(Usage, ["key_exchange", "signature", "unknown"]);
    assert_wire!(
        HowFound,
        ["ebpf", "active_probe", "static_scan", "build_time"]
    );
    assert_wire!(RiskLevel, ["low", "medium", "high", "critical"]);
    assert_wire!(LinkType, ["dynamic", "static", "appliance", "unknown"]);
    assert_wire!(Proto, ["tcp", "udp"]);
    assert_wire!(HandshakeFailure, ["refused", "client", "service"]);
}
