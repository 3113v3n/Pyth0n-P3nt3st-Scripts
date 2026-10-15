from utils.external.external_pipeline import ExternalPipeline


def test_progress_snapshot_defaults_before_any_run():
    pipeline = ExternalPipeline()

    snapshot = pipeline.get_progress_snapshot()

    assert snapshot["status_message"] == "Preparing external assessment..."
    assert snapshot["progress_ratio"] == 0.0
    assert snapshot["total_scanned"] == 0
    assert snapshot["total_hosts"] == 0


def test_progress_snapshot_tracks_phase_index_and_status():
    pipeline = ExternalPipeline()

    pipeline._reset_progress(phase_total=4)
    pipeline._set_phase_progress("probe", 2)

    snapshot = pipeline.get_progress_snapshot()

    assert snapshot["total_hosts"] == 4
    assert snapshot["total_scanned"] == 2
    assert snapshot["progress_ratio"] == 0.5
    assert snapshot["status_message"] == "Running phase: probe"


def test_set_status_message_overrides_status_without_changing_progress():
    pipeline = ExternalPipeline()

    pipeline._reset_progress(phase_total=3)
    pipeline._set_phase_progress("recon", 3)
    pipeline.set_status_message("Generating AI summary of external findings...")

    snapshot = pipeline.get_progress_snapshot()

    assert snapshot["status_message"] == "Generating AI summary of external findings..."
    assert snapshot["total_scanned"] == 3
    assert snapshot["total_hosts"] == 3


def test_run_updates_progress_through_effective_phases(tmp_path, monkeypatch):
    pipeline = ExternalPipeline()
    seen_totals = []

    def _fake_recon(domain, workdir, prior):
        seen_totals.append(dict(pipeline.get_progress_snapshot()))
        return {"hosts": []}

    monkeypatch.setattr(pipeline, "_run_recon", _fake_recon)
    monkeypatch.setattr(pipeline, "_print_phase_summary", lambda phase, result: None)
    monkeypatch.setattr(pipeline, "_cleanup_runtime_artifacts", lambda run_dir, results: None)
    monkeypatch.setattr(pipeline, "_build_run_dir", lambda base_dir, domain: tmp_path)

    pipeline.run(target_domain="example.com", base_dir=tmp_path, phases=("recon",))

    assert seen_totals[0]["status_message"] == "Running phase: recon"
    assert seen_totals[0]["total_hosts"] == 1
    assert seen_totals[0]["total_scanned"] == 1
