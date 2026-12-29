use super::*;

#[test]
fn independent_live_authorization_is_not_selected_or_archived_by_timestamp() {
    for (live_gen, stored_gen) in [(2, 1), (1, 2)] {
        for destination in ["Alpha", "Beta"] {
            let f = Fixture::new(StateBackend::Json);
            let stored = auth("alpha", stored_gen);
            let live = auth("alpha", live_gen);
            let store = f.service.store();
            let mut vault = store.load().unwrap();
            vault.put_account(&stored, "Alpha", true).unwrap();
            store.save(&vault).unwrap();
            fs::write(f.service.home.join("auth.json"), live).unwrap();
            let before = f.targets();
            let err = f
                .service
                .switch(destination, SwitchOptions::default())
                .err()
                .unwrap();
            assert!(matches!(err, CoreError::PreflightBlocked { .. }));
            assert!(err.to_string().contains("different authorizations"));
            assert!(f.targets() == before);
        }
    }
}
