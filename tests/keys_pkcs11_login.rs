//! The `Pkcs11KeyStore` checks that need the login of the process for themselves, one at a time: a
//! PKCS#11 login is the application's. See `keys_pkcs11.rs` for the environment variables.

#![cfg(feature = "pkcs11")]
#![allow(clippy::print_stderr)]

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::session::UserType;
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use identity_kit::jose::{JwsAlgorithm, KeyType};
use identity_kit::keys::{
    KeyId, KeySpec, KeyStore as _, KeyStoreError, Pkcs11Error, Pkcs11KeyStore,
    Pkcs11KeyStoreOptions,
};

/// Held by each test: the login is the process's.
static LOGIN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Logs the process out of the token `store` is on, behind the store's back, as a token does that
/// lost its logins.
fn log_out(store: &Pkcs11KeyStore) {
    let module = Pkcs11::new(store.module()).unwrap();
    let slot = Slot::try_from(store.slot()).unwrap();
    module.open_ro_session(slot).unwrap().logout().unwrap();
}

#[tokio::test]
async fn a_store_logs_in_again_after_the_token_logged_it_out() {
    let _login = LOGIN.lock().await;
    let Ok(module) = std::env::var("PKCS11_MODULE") else {
        eprintln!("PKCS11_MODULE is not set; skipping the PKCS#11 tests");
        return;
    };
    let label = std::env::var("PKCS11_TOKEN_LABEL").expect("PKCS11_TOKEN_LABEL is set");
    let pin = std::env::var("PKCS11_PIN").expect("PKCS11_PIN is set");
    let store = Pkcs11KeyStore::open(&module, label.as_str(), Some(&pin)).unwrap();
    let _ = store.delete(&KeyId::new("logged-out")).await;
    let key = store
        .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256).with_label("logged-out"))
        .await
        .unwrap();
    log_out(&store);

    let signature = store.sign(&key, JwsAlgorithm::ES256, b"x").await;

    store.delete(&key).await.unwrap();
    assert_eq!(signature.unwrap().len(), 64);
}

/// Every session is gone, as after a restart of an HSM.
#[tokio::test]
async fn a_store_opens_new_sessions_after_the_token_closed_them() {
    let _login = LOGIN.lock().await;
    let Ok(module) = std::env::var("PKCS11_MODULE") else {
        eprintln!("PKCS11_MODULE is not set; skipping the PKCS#11 tests");
        return;
    };
    let label = std::env::var("PKCS11_TOKEN_LABEL").expect("PKCS11_TOKEN_LABEL is set");
    let pin = std::env::var("PKCS11_PIN").expect("PKCS11_PIN is set");
    let options = Pkcs11KeyStoreOptions::new().sessions(1);
    let store = Pkcs11KeyStore::open_with(&module, label.as_str(), Some(&pin), options).unwrap();
    let _ = store.delete(&KeyId::new("sessions-closed")).await;
    let key = store
        .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256).with_label("sessions-closed"))
        .await
        .unwrap();
    let slot = Slot::try_from(store.slot()).unwrap();

    // Twice, as the pool must still have room for a session after it replaced one.
    for _ in 0..2 {
        // Finalizing the module closes every session and logs the process out.
        Pkcs11::new(store.module()).unwrap().finalize().unwrap();
        let module = Pkcs11::new(store.module()).unwrap();
        module
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .unwrap();
        // Assigns the slot ids again in modules that do so on demand.
        assert!(module.get_all_slots().unwrap().contains(&slot));
        let signature = store.sign(&key, JwsAlgorithm::ES256, b"x").await;
        assert_eq!(signature.unwrap().len(), 64);
    }
    store.delete(&key).await.unwrap();
}

/// Another PIN on the token, until this is dropped, also by a failing test.
struct ChangedPin {
    context: Pkcs11,
    slot: Slot,
    original: AuthPin,
    changed: AuthPin,
}

impl ChangedPin {
    fn new(store: &Pkcs11KeyStore, pin: &str) -> Self {
        let this = Self {
            context: Pkcs11::new(store.module()).unwrap(),
            slot: Slot::try_from(store.slot()).unwrap(),
            original: AuthPin::from(pin.to_owned()),
            changed: AuthPin::from(format!("{pin}-changed")),
        };
        let session = this.context.open_rw_session(this.slot).unwrap();
        session.set_pin(&this.original, &this.changed).unwrap();
        this
    }
}

impl Drop for ChangedPin {
    fn drop(&mut self) {
        let restored = self.context.open_rw_session(self.slot).and_then(|session| {
            // Fails when the process is still logged in, which is as good.
            let _ = session.login(UserType::User, Some(&self.changed));
            session.set_pin(&self.changed, &self.original)
        });
        if let Err(error) = restored {
            eprintln!("The token's PIN could not be restored: {error}");
        }
    }
}

/// A token locks after a few wrong PINs, so the store tries a refused one once, however often it
/// is used afterwards.
#[tokio::test]
async fn a_refused_pin_is_not_tried_again() {
    let _login = LOGIN.lock().await;
    let Ok(module) = std::env::var("PKCS11_MODULE") else {
        eprintln!("PKCS11_MODULE is not set; skipping the PKCS#11 tests");
        return;
    };
    let label = std::env::var("PKCS11_TOKEN_LABEL").expect("PKCS11_TOKEN_LABEL is set");
    let pin = std::env::var("PKCS11_PIN").expect("PKCS11_PIN is set");
    let store = Pkcs11KeyStore::open(&module, label.as_str(), Some(&pin)).unwrap();
    let changed = ChangedPin::new(&store, &pin);
    log_out(&store);

    let first = store.exists(&KeyId::new("any")).await;
    let second = store.exists(&KeyId::new("any")).await;

    drop(changed);
    let pkcs11 = |result: Result<bool, KeyStoreError>| match result {
        Err(KeyStoreError::Backend(source)) => *source.downcast::<Pkcs11Error>().unwrap(),
        other => panic!("expected a backend error, got {other:?}"),
    };
    let first = pkcs11(first);
    assert!(
        first.is_pin_refused() && !matches!(first, Pkcs11Error::PinRefused),
        "{first:?}"
    );
    assert!(matches!(pkcs11(second), Pkcs11Error::PinRefused));
}

#[test]
fn a_wrong_pin_fails_open_not_the_first_signature() {
    let _login = LOGIN.blocking_lock();
    let Ok(module) = std::env::var("PKCS11_MODULE") else {
        eprintln!("PKCS11_MODULE is not set; skipping the PKCS#11 tests");
        return;
    };
    let label = std::env::var("PKCS11_TOKEN_LABEL").expect("PKCS11_TOKEN_LABEL is set");
    let pin = std::env::var("PKCS11_PIN").expect("PKCS11_PIN is set");
    assert_ne!(pin, "not-the-pin");

    let error = Pkcs11KeyStore::open(&module, label.as_str(), Some("not-the-pin")).unwrap_err();
    let KeyStoreError::Backend(source) = &error else {
        panic!("expected a backend error, got {error:?}");
    };
    let pkcs11 = source
        .downcast_ref::<Pkcs11Error>()
        .expect("the backend error is a Pkcs11Error");
    assert!(
        matches!(
            pkcs11,
            Pkcs11Error::Call {
                function: "C_Login",
                ..
            }
        ),
        "{error:?}"
    );
    assert!(error.to_string().contains("C_Login failed"), "{error}");

    // The right PIN opens the same token afterwards.
    let store = Pkcs11KeyStore::open(&module, label.as_str(), Some(&pin)).unwrap();
    assert_eq!(store.token_label(), label);
}
