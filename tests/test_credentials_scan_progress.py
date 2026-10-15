from utils.internal.test_creds import CredentialsUtil


def test_scan_progress_snapshot_defaults_before_any_test():
    harness = CredentialsUtil()

    snapshot = harness.get_scan_progress_snapshot()

    assert snapshot["status_message"] == "Preparing credential test..."
    assert snapshot["progress_ratio"] == 0.0
    assert snapshot["total_scanned"] == 0
    assert snapshot["total_hosts"] == 0


def test_scan_progress_tracks_totals_and_increments():
    harness = CredentialsUtil()

    harness._reset_scan_progress()
    harness._set_scan_total(4)
    harness._set_scan_status("Testing credentials for alice@10.0.0.1...")
    harness._increment_scan_progress()
    harness._increment_scan_progress()

    snapshot = harness.get_scan_progress_snapshot()

    assert snapshot["total_hosts"] == 4
    assert snapshot["total_scanned"] == 2
    assert snapshot["progress_ratio"] == 0.5
    assert snapshot["status_message"] == "Testing credentials for alice@10.0.0.1..."


def test_test_credentials_updates_progress_per_credential(tmp_path, monkeypatch):
    harness = CredentialsUtil()
    run_calls = []

    monkeypatch.setattr(harness, "run_nxc", lambda username, password, domain, save_dir: run_calls.append(username))

    seen_snapshots = []

    def _record(username, password, domain, save_dir):
        run_calls.append(username)
        seen_snapshots.append(dict(harness.get_scan_progress_snapshot()))

    monkeypatch.setattr(harness, "run_nxc", _record)
    monkeypatch.setattr(
        harness,
        "split_pass_file",
        lambda: {"alice": "Winter2024!", "bob": "Summer2024!"},
    )

    harness.test_credentials(
        target="10.0.0.1",
        domain="example.local",
        output_file=str(tmp_path / "success.txt"),
        passlist=str(tmp_path / "creds.txt"),
        save_dir=str(tmp_path),
    )

    assert run_calls == ["alice", "bob"]
    assert seen_snapshots[0]["total_hosts"] == 2
    assert seen_snapshots[0]["total_scanned"] == 0
    assert "alice" in seen_snapshots[0]["status_message"]

    final_snapshot = harness.get_scan_progress_snapshot()
    assert final_snapshot["total_scanned"] == 2
    assert final_snapshot["progress_ratio"] == 1.0
