// Every workspace stylesheet, in cascade order: when two rules tie, the later
// file wins; themes.css follows style.css to override color roles.
// main.tsx imports this module first, so the order is fixed here and does not depend on which places load their
// chunk first (lazy.tsx). Modules still import their own stylesheet; those
// imports find it already loaded. A new stylesheet is added here too, at the
// position its importer has in this list (test/styles-order.mjs checks).
import "./kit.css";
import "./client-missing.css";
import "./command-palette.css";
import "./completion.css";
import "./perf.css";
import "./table-data.css";
import "./import-csv.css";
import "./query-digest.css";
import "./editor.css";
import "./editor-cm.css";
import "./editor-extras.css";
import "./editor-find.css";
import "./editor-insights.css";
import "./result-grid.css";
import "./editor-panels.css";
import "./home.css";
import "./connections-readiness.css";
import "./digest.css";
import "./health.css";
import "./baselines.css";
import "./instruments.css";
import "./extensions.css";
import "./locks.css";
import "./accounts.css";
import "./schema-diagram.css";
import "./table-structure.css";
import "./schema-versions.css";
import "./errorlog.css";
import "./report.css";
import "./tuning.css";
import "./sessions.css";
import "./report-table.css";
import "./indexes.css";
import "./tables.css";
import "./config.css";
import "./ops.css";
import "./service.css";
import "./topology-presentation.css";
import "./group-connections.css";
import "./replication-topology.css";
import "./replication.css";
import "./catalog-actions.css";
import "./cluster.css";
import "./proxysql.css";
import "./readyset.css";
import "./server.css";
import "./settings.css";
import "./audit.css";
import "./objectChanges.css";
import "./ddl-progress.css";
import "./server-compare.css";
import "./parameter-versions.css";
import "./compare-shared.css";
import "./files.css";
import "./ssh-connections.css";
import "./connections-grid.css";
import "./connections-sections.css";
import "./connections-inspector.css";
import "./files-place.css";
import "./topology-place.css";
import "./style.css";
import "./themes.css";
