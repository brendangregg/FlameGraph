/** DuckDB conversion evidence from alter_algorithm.predict (`duckdb`):
 * blockers the server refuses and changes DuckDB makes, each with its source.
 * Shared by the editor's ALTER review and reviewed actions, and shown
 * whether or not the algorithm itself was predicted. Advisory only. */
export type DuckdbConversionEvidence = {
  blockers: { code: string; text: string; source: string }[];
  changes: { code: string; text: string; source: string }[];
} | null;

export function DuckdbConversion({ prediction }: { prediction: { duckdb?: DuckdbConversionEvidence } }) {
  const duckdb = prediction.duckdb;
  if (!duckdb) return null;
  return <div className="duckdb-conversion">
    {duckdb.blockers.length > 0 && <div role="alert">DuckDB refuses this conversion:
      <ul>{duckdb.blockers.map((item, i) => <li key={i}>{item.text} <span className="alter-prediction-source">Source: {item.source}</span></li>)}</ul>
    </div>}
    {duckdb.changes.length > 0 && <div>What changes in DuckDB:
      <ul>{duckdb.changes.map((item, i) => <li key={i}>{item.text} <span className="alter-prediction-source">Source: {item.source}</span></li>)}</ul>
    </div>}
  </div>;
}
