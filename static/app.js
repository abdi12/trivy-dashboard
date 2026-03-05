// Use relative URL for API calls
const API_URL = '';

document.addEventListener('DOMContentLoaded', () => {
    fetchSummary();
    fetchScans();
});

async function fetchSummary() {
    try {
        const response = await fetch(`${API_URL}/summary`);
        const summaries = await response.json();

        if (summaries.length > 0) {
            const latest = summaries[summaries.length - 1];
            updateChart(latest);
            updateStats(summaries);
        }
    } catch (error) {
        console.error('Error fetching summary:', error);
    }
}

async function fetchScans() {
    try {
        const response = await fetch(`${API_URL}/scans`);
        const scans = await response.json();

        const summariesResponse = await fetch(`${API_URL}/summary`);
        const summaries = await summariesResponse.json();
        const summaryMap = Object.fromEntries(summaries.map(s => [s.scan_id, s]));

        const tableBody = document.getElementById('scanTableBody');
        tableBody.innerHTML = ''; // Clear previous content

        scans.forEach(scan => {
            const summary = summaryMap[scan.id] || { total: 0 };
            const row = document.createElement('tr');
            row.className = 'border-b hover:bg-gray-50';

            // Securely create elements
            const cells = [
                { text: scan.id.toString() },
                { text: scan.artifact_name, className: 'font-medium' },
                { text: scan.artifact_type },
                { html: `<span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-gray-100 text-gray-800">${summary.total} Total</span>` },
                { text: new Date(scan.created_at).toLocaleString(), className: 'text-gray-500' },
                { html: `<button onclick="viewDetails(${scan.id})" class="text-blue-600 hover:text-blue-900 font-medium">View Details</button>` }
            ];

            cells.forEach(cellData => {
                const td = document.createElement('td');
                td.className = 'px-6 py-4 ' + (cellData.className || '');
                if (cellData.html) {
                    td.innerHTML = cellData.html; // Still using innerHTML for controlled components like buttons/spans
                } else {
                    td.textContent = cellData.text; // Use textContent for user data
                }
                row.appendChild(td);
            });

            tableBody.appendChild(row);
        });
    } catch (error) {
        console.error('Error fetching scans:', error);
    }
}

function updateChart(data) {
    const ctx = document.getElementById('summaryChart').getContext('2d');
    new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Critical', 'High', 'Medium', 'Low', 'Unknown'],
            datasets: [{
                data: [data.critical, data.high, data.medium, data.low, data.unknown],
                backgroundColor: ['#ef4444', '#f97316', '#eab308', '#3b82f6', '#9ca3af'],
            }]
        },
        options: {
            responsive: true,
            plugins: {
                legend: { position: 'bottom' }
            }
        }
    });
}

function updateStats(summaries) {
    let totals = { critical: 0, high: 0, medium: 0, low: 0 };
    summaries.forEach(s => {
        totals.critical += s.critical;
        totals.high += s.high;
        totals.medium += s.medium;
        totals.low += s.low;
    });

    document.getElementById('statCritical').textContent = totals.critical;
    document.getElementById('statHigh').textContent = totals.high;
    document.getElementById('statMedium').textContent = totals.medium;
    document.getElementById('statLow').textContent = totals.low;
}

async function viewDetails(scanId) {
    try {
        const response = await fetch(`${API_URL}/scans/${scanId}/vulnerabilities`);
        const vulnerabilities = await response.json();

        document.getElementById('modalTitle').textContent = `Scan Details (ID: ${scanId})`;
        const tableBody = document.getElementById('modalTableBody');
        tableBody.innerHTML = '';

        vulnerabilities.forEach(v => {
            const row = document.createElement('tr');
            row.className = 'border-b';

            // Severity cell
            const tdSev = document.createElement('td');
            tdSev.className = 'py-3 px-4';
            const spanSev = document.createElement('span');
            spanSev.className = `px-2 py-1 rounded text-xs font-bold uppercase ${getSeverityClass(v.severity)}`;
            spanSev.textContent = v.severity;
            tdSev.appendChild(spanSev);
            row.appendChild(tdSev);

            // Package cell
            const tdPkg = document.createElement('td');
            tdPkg.className = 'py-3 px-4 font-medium';
            tdPkg.textContent = `${v.pkg_name} (${v.installed_version})`;
            row.appendChild(tdPkg);

            // ID cell
            const tdId = document.createElement('td');
            tdId.className = 'py-3 px-4 text-sm';
            tdId.textContent = v.vulnerability_id;
            row.appendChild(tdId);

            // Fixed version cell
            const tdFixed = document.createElement('td');
            tdFixed.className = 'py-3 px-4 text-sm text-green-600 font-medium';
            tdFixed.textContent = v.fixed_version || 'N/A';
            row.appendChild(tdFixed);

            tableBody.appendChild(row);
        });

        document.getElementById('detailModal').classList.remove('hidden');
    } catch (error) {
        console.error('Error fetching details:', error);
    }
}

function closeModal() {
    document.getElementById('detailModal').classList.add('hidden');
}

function getSeverityClass(severity) {
    const s = severity.toUpperCase();
    if (s === 'CRITICAL') return 'bg-red-100 text-red-800';
    if (s === 'HIGH') return 'bg-orange-100 text-orange-800';
    if (s === 'MEDIUM') return 'bg-yellow-100 text-yellow-800';
    if (s === 'LOW') return 'bg-blue-100 text-blue-800';
    return 'bg-gray-100 text-gray-800';
}
