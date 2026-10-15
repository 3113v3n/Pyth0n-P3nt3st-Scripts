from utils.mobile.mobile_commands import MobileCommands


def test_scan_progress_snapshot_defaults_before_any_scan():
    mobile = MobileCommands()

    snapshot = mobile.get_scan_progress_snapshot()

    assert snapshot["status_message"] == "Preparing mobile assessment..."
    assert snapshot["progress_ratio"] == 0.0
    assert snapshot["total_scanned"] == 0
    assert snapshot["total_hosts"] == 0


def test_scan_progress_tracks_file_counts_and_status():
    mobile = MobileCommands()

    mobile._reset_scan_progress(app_index=1, app_total=1, app_name="app.apk")
    mobile._set_scan_status("Scanning 10 extracted file(s)...")
    mobile._set_scan_total_files(10)
    for _ in range(4):
        mobile._increment_scan_progress()

    snapshot = mobile.get_scan_progress_snapshot()

    assert snapshot["total_hosts"] == 10
    assert snapshot["total_scanned"] == 4
    assert snapshot["progress_ratio"] == 0.4
    assert "Scanning 10 extracted file(s)..." in snapshot["status_message"]


def test_scan_progress_prefixes_status_with_app_index_when_batching():
    mobile = MobileCommands()

    mobile._reset_scan_progress(app_index=2, app_total=5, app_name="second.apk")
    mobile._set_scan_status("Running nuclei templates...")

    snapshot = mobile.get_scan_progress_snapshot()

    assert snapshot["status_message"] == "App 2/5 (second.apk) — Running nuclei templates..."


def test_scan_progress_omits_app_prefix_for_a_single_application():
    mobile = MobileCommands()

    mobile._reset_scan_progress(app_index=0, app_total=0, app_name="only.apk")
    mobile._set_scan_status("Extracting only.apk...")

    snapshot = mobile.get_scan_progress_snapshot()

    assert snapshot["status_message"] == "Extracting only.apk..."
