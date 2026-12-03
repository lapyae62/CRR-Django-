export default function AboutPage() {
  return (
    <div className="container">
      <div className="card">
        <h1>About the System</h1>
        <p>
          The Crime Report &amp; Record System (CRR) streamlines coordination between citizens,
          station-level officers, regional supervisors, and system administrators.
        </p>
        <ul>
          <li>
            <strong>Lower-Ranked Officers</strong> (Constable, Sub-Inspector, Inspector): view
            regional reports, accept assigned cases, update investigation records, and upload
            evidence.
          </li>
          <li>
            <strong>Higher-Ranked Officers</strong> (Superintendent, Director General): assign
            unclaimed regional reports to officers and review station transfer or rank requests.
          </li>
          <li>
            <strong>Administrators</strong>: oversee all crime reports, manage officer accounts,
            and finalize approved rank/region changes.
          </li>
        </ul>
      </div>
    </div>
  );
}
