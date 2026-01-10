const express = require('express');
const multer = require('multer');
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const cors = require('cors');

const app = express();
const upload = multer();

app.use(cors());
app.use(express.json());

// Simple health check
app.get('/api/multi-engine/health', (req, res) => {
    res.json({ status: 'OK', message: 'Simple server running' });
});

// Simplified upload endpoint
app.post('/api/multi-engine/analyze', upload.single('file'), async (req, res) => {
    try {
        console.log('📁 File upload received:', req.file.originalname);
        
        // Create temp file
        const tempDir = 'C:\\temp\\neurosec';
        const tempFile = path.join(tempDir, `simple_${Date.now()}_${req.file.originalname}`);
        
        // Write file
        fs.writeFileSync(tempFile, req.file.buffer);
        console.log('💾 File saved to:', tempFile);
        
        // Run Python scanner
        const pythonProcess = spawn('python', [
            path.join(__dirname, 'scan_cli_fast.py'),
            tempFile,
            '--output-format', 'json',
            '--timeout', '90'
        ], { 
            cwd: __dirname,
            stdio: ['inherit', 'pipe', 'pipe']
        });
        
        let stdout = '';
        let stderr = '';
        
        pythonProcess.stdout.on('data', (data) => {
            stdout += data.toString();
        });
        
        pythonProcess.stderr.on('data', (data) => {
            stderr += data.toString();
        });
        
        pythonProcess.on('close', (code) => {
            // Clean up
            try {
                fs.unlinkSync(tempFile);
            } catch (e) {}
            
            console.log(`🔍 Python scanner finished with code: ${code}`);
            
            if (code === 0) {
                try {
                    const jsonMatch = stdout.match(/\{[\s\S]*\}/);
                    if (jsonMatch) {
                        const result = JSON.parse(jsonMatch[0]);
                        res.json(result);
                    } else {
                        res.status(500).json({ error: 'No JSON output from scanner' });
                    }
                } catch (e) {
                    res.status(500).json({ error: 'Failed to parse scanner output' });
                }
            } else {
                res.status(500).json({ error: `Scanner failed with code ${code}` });
            }
        });
        
        // Timeout after 2 minutes
        setTimeout(() => {
            pythonProcess.kill('SIGTERM');
            res.status(500).json({ error: 'Scanner timeout' });
        }, 120000);
        
    } catch (error) {
        console.error('❌ Upload error:', error);
        res.status(500).json({ error: error.message });
    }
});

const PORT = 5001;
app.listen(PORT, () => {
    console.log(`🚀 Simple server running on http://localhost:${PORT}`);
});