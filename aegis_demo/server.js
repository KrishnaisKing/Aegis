// server.js — AEGIS v3.0 Backend (WSL / Linux + Windows Compatible)
const express = require('express');
const { execFile, execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const WORK_DIR = __dirname;
const SANDBOX_FILE = 'live_sandbox.csv';

app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(WORK_DIR, 'public')));

function isValidCsvName(name) {
    return typeof name === 'string' && /^[a-zA-Z0-9_\-.]+\.csv$/.test(name);
}

/*
 * Resolve & auto-compile C engine binary on WSL/Linux when aegis.c is newer
 * than ./aegis so `node server.js` never accidentally runs a stale binary.
 */
function resolveEngineBinary() {
    if (process.platform === 'win32') {
        return path.join(WORK_DIR, 'aegis.exe');
    }
    const binPath = path.join(WORK_DIR, 'aegis');
    const srcPath = path.join(WORK_DIR, 'aegis.c');
    try {
        const needsBuild =
            !fs.existsSync(binPath) ||
            fs.statSync(srcPath).mtimeMs > fs.statSync(binPath).mtimeMs;
        if (needsBuild && fs.existsSync(srcPath)) {
            console.log('[AEGIS BUILD] Compiling fresh ./aegis binary with gcc -O2...');
            execFileSync('gcc', ['-O2', '-Wall', 'aegis.c', '-o', 'aegis'], {
                cwd: WORK_DIR,
                stdio: 'inherit'
            });
        }
    } catch (err) {
        console.warn('[AEGIS BUILD] Auto-compile skipped:', err.message);
    }
    return binPath;
}

function parseTelemetry(stdout) {
    const telemetry = {};
    const hashMatch = stdout.match(
        /\[DSA:HASH_TABLE\] Accounts=(\d+) \| Buckets=(\d+) \| LoadFactor=([\d.]+) \| Collisions=(\d+) \| MaxChain=(\d+)/
    );
    if (hashMatch) {
        telemetry.hashTable = {
            accounts: Number(hashMatch[1]),
            buckets: Number(hashMatch[2]),
            loadFactor: Number(hashMatch[3]),
            collisions: Number(hashMatch[4]),
            maxChain: Number(hashMatch[5])
        };
    }

    const graphMatch = stdout.match(
        /\[DSA:ADJ_GRAPH\]\s+Vertices=(\d+) \| DirectedEdges=(\d+) \| TemporalPrunes=(\d+)/
    );
    if (graphMatch) {
        telemetry.graph = {
            vertices: Number(graphMatch[1]),
            edges: Number(graphMatch[2]),
            temporalPrunes: Number(graphMatch[3])
        };
    }

    const queueMatch = stdout.match(
        /\[DSA:BFS_QUEUE\]\s+Enqueues=(\d+) \| Dequeues=(\d+) \| PeakOccupancy=(\d+)\/(\d+)/
    );
    if (queueMatch) {
        telemetry.bfsQueue = {
            enqueues: Number(queueMatch[1]),
            dequeues: Number(queueMatch[2]),
            peakOccupancy: Number(queueMatch[3]),
            capacity: Number(queueMatch[4])
        };
    }

    const stackMatch = stdout.match(
        /\[DSA:DFS_STACK\]\s+Pushes=(\d+) \| Pops=(\d+) \| PeakDepth=(\d+)\/(\d+)/
    );
    if (stackMatch) {
        telemetry.dfsStack = {
            pushes: Number(stackMatch[1]),
            pops: Number(stackMatch[2]),
            peakDepth: Number(stackMatch[3]),
            capacity: Number(stackMatch[4])
        };
    }

    const heapMatch = stdout.match(/\[DSA:MAX_HEAP\]\s+Inserts=(\d+) \| Extracts=(\d+)/);
    if (heapMatch) {
        telemetry.maxHeap = {
            inserts: Number(heapMatch[1]),
            extracts: Number(heapMatch[2])
        };
    }

    const sparseMatch = stdout.match(
        /\[DSA:SPARSE_SET\] Epochs=(\d+) \| PeakPairs=(\d+) \| Memory=(\d+) KB/
    );
    if (sparseMatch) {
        telemetry.sparseSet = {
            epochs: Number(sparseMatch[1]),
            peakPairs: Number(sparseMatch[2]),
            memoryKb: Number(sparseMatch[3]),
            legacyMatrixKb: 195312
        };
    }

    return telemetry;
}

function runEngineScan(targetFile, originId, callback) {
    const binPath = resolveEngineBinary();
    if (!fs.existsSync(binPath)) {
        return callback(
            new Error(
                `Compiled engine binary not found at ${binPath}. Run: gcc -O2 aegis.c -o aegis`
            )
        );
    }

    const alertLogPath = path.join(WORK_DIR, 'fraud_alerts.log');
    if (fs.existsSync(alertLogPath)) {
        fs.unlinkSync(alertLogPath);
    }

    const args = ['--batch', targetFile];
    if (originId !== undefined && originId !== null && String(originId).trim() !== '') {
        args.push('--origin', String(parseInt(originId, 10)));
    }

    const startNs = process.hrtime.bigint();
    execFile(binPath, args, { cwd: WORK_DIR, timeout: 15000 }, (error, stdout, stderr) => {
        if (error) {
            return callback(new Error(stderr || error.message));
        }

        const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
        const csvPath = path.join(WORK_DIR, targetFile);
        const csv = fs.readFileSync(csvPath, 'utf8');
        const alerts = fs.existsSync(alertLogPath)
            ? fs.readFileSync(alertLogPath, 'utf8')
            : '';

        callback(null, {
            dataset: targetFile,
            engineOutput: stdout,
            csvData: csv,
            alertData: alerts,
            telemetry: parseTelemetry(stdout),
            elapsedMs: Number(elapsedMs.toFixed(2))
        });
    });
}

app.get('/api/datasets', (req, res) => {
    try {
        const files = fs
            .readdirSync(WORK_DIR)
            .filter((f) => f.endsWith('.csv'))
            .sort();
        res.json({ datasets: files });
    } catch (err) {
        res.status(500).json({ error: 'Unable to list CSV datasets.' });
    }
});

app.get('/api/run-scan', (req, res) => {
    const targetFile = req.query.filename || 'transactions.csv';
    const originId = req.query.origin;

    if (!isValidCsvName(targetFile)) {
        return res.status(400).json({ error: 'Invalid CSV filename format.' });
    }

    const fullPath = path.join(WORK_DIR, targetFile);
    if (!fs.existsSync(fullPath)) {
        return res.status(404).json({ error: `Dataset '${targetFile}' not found.` });
    }

    if (originId !== undefined && originId !== '' && !/^\d+$/.test(String(originId))) {
        return res.status(400).json({ error: 'Origin Account ID must be a non-negative integer.' });
    }

    runEngineScan(targetFile, originId, (err, payload) => {
        if (err) {
            console.error('[AEGIS ERROR]', err.message);
            return res.status(500).json({ error: err.message });
        }
        res.json(payload);
    });
});

/*
 * Injects a live transaction into `live_sandbox.csv` (cloning from `baseDataset`
 * if sandbox doesn't exist yet) so benchmark CSVs stay clean during demos.
 */
app.post('/api/inject-transaction', (req, res) => {
    const { baseDataset, sender, receiver, amount, timestamp } = req.body || {};
    const senderNum = Number(sender);
    const receiverNum = Number(receiver);
    const amountNum = Number(amount);

    if (!Number.isInteger(senderNum) || senderNum < 0) {
        return res.status(400).json({ error: 'Sender ID must be a non-negative integer.' });
    }
    if (!Number.isInteger(receiverNum) || receiverNum < 0) {
        return res.status(400).json({ error: 'Receiver ID must be a non-negative integer.' });
    }
    if (senderNum === receiverNum) {
        return res.status(400).json({ error: 'Self-loop rejected: Sender and Receiver cannot match.' });
    }
    if (!Number.isFinite(amountNum) || amountNum <= 0) {
        return res.status(400).json({ error: 'Amount must be greater than 0.' });
    }

    const sandboxPath = path.join(WORK_DIR, SANDBOX_FILE);
    if (!fs.existsSync(sandboxPath)) {
        const seedName = isValidCsvName(baseDataset) ? baseDataset : 'transactions.csv';
        const seedPath = path.join(WORK_DIR, seedName);
        if (fs.existsSync(seedPath) && seedName !== SANDBOX_FILE) {
            fs.copyFileSync(seedPath, sandboxPath);
        } else {
            fs.writeFileSync(sandboxPath, 'sender,receiver,amount,timestamp\n', 'utf8');
        }
    }

    /* Default timestamp to (latest ledger timestamp + 30s) so live injections connect temporally */
    let txTimestamp = Number(timestamp);
    if (!Number.isInteger(txTimestamp) || txTimestamp <= 0) {
        const existing = fs.readFileSync(sandboxPath, 'utf8').trim().split(/\r?\n/);
        let maxTs = Math.floor(Date.now() / 1000);
        let foundAny = false;
        for (let i = 1; i < existing.length; i++) {
            const parts = existing[i].split(',');
            if (parts.length >= 4) {
                const ts = parseInt(parts[3], 10);
                if (!Number.isNaN(ts) && (!foundAny || ts > maxTs)) {
                    maxTs = ts;
                    foundAny = true;
                }
            }
        }
        txTimestamp = foundAny ? maxTs + 30 : maxTs;
    }

    const content = fs.readFileSync(sandboxPath, 'utf8');
    const prefix = content.endsWith('\n') || content.length === 0 ? '' : '\n';
    const newRow = `${prefix}${senderNum},${receiverNum},${amountNum.toFixed(2)},${txTimestamp}\n`;
    fs.appendFileSync(sandboxPath, newRow, 'utf8');

    runEngineScan(SANDBOX_FILE, null, (err, payload) => {
        if (err) {
            return res.status(500).json({ error: err.message });
        }
        res.json({
            ...payload,
            injected: {
                sender: senderNum,
                receiver: receiverNum,
                amount: Number(amountNum.toFixed(2)),
                timestamp: txTimestamp
            }
        });
    });
});

app.post('/api/reset-sandbox', (req, res) => {
    const { baseDataset } = req.body || {};
    const sandboxPath = path.join(WORK_DIR, SANDBOX_FILE);
    const seedName =
        isValidCsvName(baseDataset) && baseDataset !== SANDBOX_FILE
            ? baseDataset
            : 'transactions.csv';
    const seedPath = path.join(WORK_DIR, seedName);

    if (fs.existsSync(seedPath)) {
        fs.copyFileSync(seedPath, sandboxPath);
    } else if (fs.existsSync(sandboxPath)) {
        fs.unlinkSync(sandboxPath);
    }

    runEngineScan(fs.existsSync(sandboxPath) ? SANDBOX_FILE : 'transactions.csv', null, (err, payload) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(payload);
    });
});

if (require.main === module) {
    resolveEngineBinary();
    app.listen(PORT, () => {
        console.log(`[AEGIS v3.0 WEB] Dashboard running at http://localhost:${PORT}`);
    });
}

module.exports = app;
