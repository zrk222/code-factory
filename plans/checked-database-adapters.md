# Plan: checked-database-adapters
Spec: specs/checked-database-adapters.md
Architect verdict: PASS

## Logical decomposition (phases)
1. Establish driver and schema identity before trusting a call.
2. Migrate hosted, billing and connector paths and verify tenant isolation.
3. Compare every source site, run the 426-file workspace check and confirm no static gaps before delivery.

Refactor within current limits before expanding T3 or T4. The measured line counts for intent_quality, database_context_audit, runtime_audit_tenant, import_context and hosted_control are 6000, 4000, 999, 5986 and 1995. Keep all architecture ceilings. T1 and T2 form one atomic delivery, as do T6 and T7. Review isolation pins against the final LF-normalized test sources in each group before commit.

## Tasks (atomic verification units)
- [x] T1 | slice=factoryline | files=factoryline/hosted_storage.py,tests/test_hosted_control.py | verify=`python -m pytest -q tests/test_hosted_control.py -k adapter` | Require checked adapters, preserve native transactions and test rejection of invalid owners and callbacks offline.
- [x] T2 | slice=factoryline | files=factoryline/hosted_control.py,tests/test_hosted_control.py,tests/test_hosted_postgres.py | verify=`python -m pytest -q tests/test_hosted_control.py tests/test_hosted_postgres.py` | Migrate control, advisory locks and test doubles. Review the two isolation suite source pins and verify isolation with FACTORY_TEST_POSTGRES_DSN set to a disposable PostgreSQL database, zero skips, timezone restoration, rollback, tenant policy and advisory lock tests.
- [x] T3 | slice=factoryline | files=factoryline/service_boundaries.py,factoryline/intent_quality.py,factoryline/import_context.py,tests/test_issue_955_lanes.py | verify=`python -m pytest -q tests/test_issue_955_lanes.py` | Trace the immutable adapter and schema contract from exact captured sources to each original query. Refuse spoofed guards, unresolved imports and stale bindings.
- [x] T4 | slice=factoryline | files=factoryline/database_context_audit.py,factoryline/runtime_audit_tenant.py,factoryline/service_boundaries.py,tests/test_ddl_schema_index.py | verify=`python -m pytest -q tests/test_ddl_schema_index.py` | Validate finite SQL, ownership and migration order separately per dialect. Preserve unknown effects as gaps.
- [x] T5 | slice=factoryline | files=factoryline/entitlement_http_server.py,tests/test_commercial_packaging.py | verify=`python -m pytest -q tests/test_commercial_packaging.py -k "billing or launch_report"` | Bind billing operations and isolate mock substitution from real PostgreSQL fixtures.
- [x] T6 | slice=factoryline | files=factoryline/meta_connector_api.py,tests/test_meta_connector_api.py,factoryline/hosted_control.py | verify=`python -m pytest -q tests/test_meta_connector_api.py` | Check connector ownership, SQLite and PostgreSQL parameter translation and the reviewed isolation source pin.
- [x] T7 | slice=api | files=api/index.py | verify=`python -m pytest -q tests/test_meta_connector_api.py` | Migrate the application entrypoint without changing the API, access controls or receipt semantics.
- [x] T8 | slice=tests | files=tests/test_context_efficiency.py,tests/test_issue_955_lanes.py,tests/test_database_config_source_binding.py | verify=`python -m pytest -q tests/test_context_efficiency.py tests/test_issue_955_lanes.py tests/test_database_config_source_binding.py` | Verify rejection of changed adapter sources and reconcile the original execution sites with current-file results and the full workspace inventory. Then run the current 426-file database projection and the full workspace scan with a 240 second budget. Require a source-hash mapping of 174 original operations to verified current sites and zero unaccounted calls or static gaps.
