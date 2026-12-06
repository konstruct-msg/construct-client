use super::*;
use crate::local_data::KeyStore;

fn config(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("config.json"),
        r#"{"server":"https://localhost:443","peer_id":"00000000-0000-4000-8000-000000000001"}"#,
    )
    .unwrap();
}

#[test]
fn linked_profiles_lock_independently_and_never_look_for_a_shell_session() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    let shell = base.join("construct-tui");
    config(&shell);
    std::fs::write(shell.join("session.json"), b"legacy sentinel").unwrap();
    assert!(
        LinkedProfile::open_at(base, "a").is_err(),
        "must not inherit shell config"
    );
    assert!(LinkedProfile::open_at(base, "../construct-tui").is_err());
    config(&base.join("construct-linked-a"));
    config(&base.join("construct-linked-b"));
    let a = LinkedProfile::open_at(base, "a").unwrap();
    let _b = LinkedProfile::open_at(base, "b").unwrap();
    assert!(LinkedProfile::open_at(base, "a").is_err());
    drop(a);
    assert!(LinkedProfile::open_at(base, "a").is_ok());
    assert_eq!(
        std::fs::read(shell.join("session.json")).unwrap(),
        b"legacy sentinel"
    );
    assert!(!shell.join("konstruct.lock").exists());
    let path = base.join("construct-linked-a/config.json");
    std::fs::write(path, r#"{"server":"https://localhost","peer_id":"alice"}"#).unwrap();
    assert!(
        LinkedProfile::open_at(base, "a").is_err(),
        "a display name is not an account grant"
    );
}

#[cfg(unix)]
#[test]
fn linked_profile_rejects_an_alias_before_opening_the_lock_file() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("construct-linked-a");
    let shell = tmp.path().join("construct-tui");
    config(&shell);
    symlink(&shell, &dir).unwrap();
    assert!(LinkedProfile::open_at(tmp.path(), "a").is_err());
    assert!(!shell.join("konstruct.lock").exists());
    std::fs::remove_file(&dir).unwrap();
    config(&dir);
    let sentinel = shell.join("keep");
    std::fs::write(&sentinel, b"sentinel").unwrap();
    symlink(&sentinel, dir.join("konstruct.lock")).unwrap();
    assert!(LinkedProfile::open_at(tmp.path(), "a").is_err());
    assert_eq!(std::fs::read(sentinel).unwrap(), b"sentinel");
}

#[test]
fn linked_approval_restores_the_session_key_record_and_starting_cursor() {
    // Network approval is outside this test; the QR fingerprint and key record come from
    // the same real preparation as the operator flow.
    let tmp = tempfile::tempdir().unwrap();
    let keys = KeyStore::Memory(Default::default());
    let data = DataDir::open_with(tmp.path(), keys.clone()).unwrap();
    let prep = crate::auth::prepare_join().unwrap();
    let mut session = prep.session_secrets;
    session.user_id = uuid::Uuid::new_v4().to_string();
    let id = session.device_id.clone();
    let record = prep.key_record;
    persist_approval(
        data.create_linked_store().unwrap(),
        super::super::auth::ApprovedJoin {
            session,
            key_record: record.clone(),
            cursor: Some("12-0".into()),
        },
    )
    .unwrap();
    drop(data);
    let data = DataDir::open_with(tmp.path(), keys).unwrap();
    let (store, restored) =
        super::super::auth::saved_account(data.open_linked_store().unwrap()).unwrap();
    assert_eq!(restored.device_id, id);
    assert_eq!(
        store.secure_load(crate::prekeys::KEY_RECORD).unwrap(),
        Some(record)
    );
    assert_eq!(store.load_stream_cursor().unwrap().as_deref(), Some("12-0"));
}

#[test]
fn linked_store_has_no_key_file_fallback_and_pair_never_replaces_one() {
    let tmp = tempfile::tempdir().unwrap();
    let data = DataDir::open_with(tmp.path(), KeyStore::Absent).unwrap();
    assert!(data.create_linked_store().is_err());
    assert!(!tmp.path().join("store.key").exists());
    drop(data);
    let keys = KeyStore::Memory(Default::default());
    let data = DataDir::open_with(tmp.path(), keys.clone()).unwrap();
    let store = data.create_linked_store().unwrap();
    store.put("sentinel", b"private").unwrap();
    drop(store);
    assert!(
        data.create_linked_store().is_err(),
        "must not replace a paired profile"
    );
    drop(data);
    let data = DataDir::open_with(tmp.path(), keys).unwrap();
    assert_eq!(
        data.open_store()
            .unwrap()
            .unwrap()
            .get("sentinel")
            .unwrap()
            .unwrap(),
        b"private"
    );
    assert!(!tmp.path().join("store.key").exists());
}

#[test]
fn linked_restore_rejects_a_shell_store_with_a_key_file() {
    let tmp = tempfile::tempdir().unwrap();
    let data = DataDir::open_with(tmp.path(), KeyStore::Absent).unwrap();
    let store = data.create_store(true).unwrap().unwrap();
    store.put("sentinel", b"private").unwrap();
    drop(store);
    assert!(data.open_linked_store().is_err());
    assert_eq!(
        data.open_store()
            .unwrap()
            .unwrap()
            .get("sentinel")
            .unwrap()
            .unwrap(),
        b"private"
    );
}
