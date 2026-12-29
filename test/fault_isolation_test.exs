defmodule PbaTlsWatchtower.FaultIsolationTest do
  use ExUnit.Case, async: false

  alias PbaTlsWatchtower.FaultProbe
  alias PbaTlsWatchtower.StateTable
  alias PbaTlsWatchtower.TargetSupervisor
  alias PbaTlsWatchtower.TlsInspector

  setup do
    suffix = System.unique_integer([:positive])
    reg_name = String.to_atom("TestWatchRegistry_#{suffix}")
    sup_name = String.to_atom("TestTargetSupervisor_#{suffix}")
    state_tbl = String.to_atom("test_state_table_#{suffix}")
    restart_tbl = String.to_atom("test_restart_table_#{suffix}")
    st_server = String.to_atom("TestStateTableServer_#{suffix}")

    start_supervised!({StateTable, name: st_server, state_table: state_tbl, restart_table: restart_tbl})
    start_supervised!({Registry, keys: :unique, name: reg_name})
    start_supervised!({TargetSupervisor, name: sup_name})

    stub_inspector = fn target_id, _opts ->
      obs = TlsInspector.synthetic_observation()
      {:ok, %{obs | target_id: target_id, host: target_id}}
    end

    {:ok,
     registry: reg_name,
     supervisor: sup_name,
     state_table: state_tbl,
     restart_table: restart_tbl,
     inspector: stub_inspector}
  end

  test "killing worker #2 respawns ONLY worker #2 with a new PID while workers #1 and #3 keep exact original PIDs",
       ctx do
    common_opts = [
      supervisor: ctx.supervisor,
      registry: ctx.registry,
      state_table: ctx.state_table,
      restart_table: ctx.restart_table,
      inspector: ctx.inspector,
      initial_delay_ms: 10,
      poll_interval_ms: 60_000,
      skip_validation: true
    ]

    {:ok, pid1_before} = TargetSupervisor.start_target("alpha.example.com:443", common_opts)
    {:ok, pid2_before} = TargetSupervisor.start_target("beta.example.com:443", common_opts)
    {:ok, pid3_before} = TargetSupervisor.start_target("gamma.example.com:443", common_opts)

    assert TargetSupervisor.worker_count(ctx.supervisor) == 3

    # Wait briefly for initial ETS snapshots
    Process.sleep(40)
    assert StateTable.restart_count("beta.example.com:443", ctx.restart_table) == 0

    assert {:ok, proof} =
             FaultProbe.run("beta.example.com:443",
               registry: ctx.registry,
               state_table: ctx.state_table,
               restart_table: ctx.restart_table,
               allow_non_synthetic: true,
               demo_fault_probe: true
             )

    assert proof.target_id == "beta.example.com:443"
    assert proof.old_pid == inspect(pid2_before)
    assert proof.new_pid != proof.old_pid
    assert proof.pid_changed == true
    assert proof.restart_count == 1
    assert proof.recovery_latency_ms >= 0.0
    assert proof.siblings_unchanged == true
    assert proof.sibling_count == 2
    assert String.length(proof.receipt_sha256) == 64

    # Independently confirm exact sibling PIDs in Registry are untouched
    [{pid1_after, _}] = Registry.lookup(ctx.registry, "alpha.example.com:443")
    [{pid2_after, _}] = Registry.lookup(ctx.registry, "beta.example.com:443")
    [{pid3_after, _}] = Registry.lookup(ctx.registry, "gamma.example.com:443")

    assert pid1_after == pid1_before
    assert pid3_after == pid3_before
    assert pid2_after != pid2_before
    assert Process.alive?(pid2_after)

    # Confirm ETS snapshot preserved target state and incremented restart count
    assert {:ok, snap} = StateTable.get("beta.example.com:443", ctx.state_table)
    assert snap.worker_pid == inspect(pid2_after)
    assert snap.restart_count == 1
  end

  test "FaultProbe refuses non-synthetic targets unless explicitly allowed and respects disabled flag",
       ctx do
    assert {:error, :only_synthetic_target_allowed} =
             FaultProbe.run("purposebuiltautomation.com:443",
               registry: ctx.registry,
               state_table: ctx.state_table,
               restart_table: ctx.restart_table,
               demo_fault_probe: true
             )

    assert {:error, :fault_probe_disabled} =
             FaultProbe.run(PbaTlsWatchtower.synthetic_target_id(),
               registry: ctx.registry,
               state_table: ctx.state_table,
               restart_table: ctx.restart_table,
               demo_fault_probe: false
             )
  end

  test "TargetSupervisor enforces bounded max_targets capacity", ctx do
    opts = [
      supervisor: ctx.supervisor,
      registry: ctx.registry,
      state_table: ctx.state_table,
      restart_table: ctx.restart_table,
      inspector: ctx.inspector,
      max_targets: 2,
      skip_validation: true
    ]

    assert {:ok, _} = TargetSupervisor.start_target("t1.example.com:443", opts)
    assert {:ok, _} = TargetSupervisor.start_target("t2.example.com:443", opts)
    assert {:error, :max_targets_reached} = TargetSupervisor.start_target("t3.example.com:443", opts)
  end
end
