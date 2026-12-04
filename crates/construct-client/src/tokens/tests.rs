use super::*;
use crate::grpc::GrpcError;

const NOW: i64 = 1_765_000_000_000;

/// Mutations that redden it: a new id for each envelope; a unit paid before an envelope paid; a
/// paid unit that never ages.
#[test]
fn a_message_to_an_account_is_one_spend_while_the_unit_covers() {
    let mut units = SpendUnits::default();
    let (id, paid) = units.unit("alice", "m1", NOW);
    assert!(!paid);
    assert_eq!(units.unit("alice", "m1", NOW), (id.clone(), false));
    units.paid("alice", "m1", NOW);
    assert_eq!(units.unit("alice", "m1", NOW + 1), (id.clone(), true));
    let (other, _) = units.unit("bob", "m1", NOW);
    assert_ne!(other, id, "a unit is per account");
    assert_eq!(
        units.unit("alice", "m1", NOW + rule::UNIT_COVERS_MS),
        (id, false),
        "the server's unit is gone by then: pay"
    );
}

/// Mutations that redden it: a refusal read from another status or without the prefix; a transport
/// failure read as the cap; an access refusal read as a transport failure.
#[test]
fn failures_are_read_as_the_rule_reads_them() {
    assert_eq!(
        refusal_label(&GrpcError::Status {
            code: 9,
            message: "privacy_pass:double_spent".into()
        })
        .as_deref(),
        Some("double_spent")
    );
    assert_eq!(
        refusal_label(&GrpcError::Status {
            code: 9,
            message: "other".into()
        }),
        None
    );
    assert_eq!(refusal_label(&GrpcError::transport("x")), None);
    assert_eq!(
        outcome_of_error(&GrpcError::Status {
            code: 8,
            message: String::new()
        }),
        rule::Outcome::RateLimited
    );
    assert_eq!(
        outcome_of_error(&GrpcError::Unauthenticated {
            message: String::new(),
            refusal: None
        }),
        rule::Outcome::Unauthenticated
    );
    assert_eq!(
        outcome_of_error(&GrpcError::transport("reset")),
        rule::Outcome::Transport
    );
}

/// The earlier format is read once; the core's is read as it is. Mutations that redden it: the
/// earlier records not imported; a CFE wallet imported as records.
#[test]
fn the_earlier_wallet_is_read_once_and_the_core_format_as_it_is() {
    let earlier = vec![7u8; 128];
    let wallet = wallet_from_kept(&earlier);
    assert_eq!(wallet.balance(), 2);
    let kept = wallet.to_kept().unwrap();
    assert_eq!(wallet_from_kept(&kept).balance(), 2);
    assert_eq!(wallet_from_kept(&[]).balance(), 0);
}
