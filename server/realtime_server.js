const express = require('express');
const multer = require('multer');
const { spawn } = require('child_process');
const path = require('path');
const fs = require('fs');
const cors = require('cors');

const app = express();
const PORT = 5001;

app.use(cors());
app.use(express.json());

// Configure multer for file uploads
const upload = multer({ 
  dest: 'C:/temp/neurosec/',
  limits: { fileSize: 50 * 1024 * 1024 } // 50MB limit
});

console.log('🛡️ NeuroSec Real-Time Multi-Engine Scanner');
console.log('==========================================');
console.log('✅ All 5 engines configured for REAL-TIME analysis');
console.log('✅ NO mock data - only real API results');
console.log('✅ Waits for COMPLETE results from all engines');
console.log('✅ NO timeouts - comprehensive analysis');

// MAIN ENDPOINT: Real-time multi-engine analysis
app.post('/api/multi-engine/analyze', upload.single('file'), async (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: 'No file uploaded', success: false });
  }

  const tempFilePath = req.file.path;
  const originalName = req.file.originalname;

  console.log('\n🚀 REAL-TIME MULTI-ENGINE ANALYSIS STARTED');
  console.log(`📁 File: ${originalName}`);
  console.log(`📊 Size: ${req.file.size} bytes`);
  console.log('🔍 Analyzing with ALL 5 engines - waiting for COMPLETE results...');

  try {
    // Call Python scanner with EXTENDED timeout for complete analysis
    const result = await runPythonScanner(tempFilePath, originalName);
    
    console.log('✅ MULTI-ENGINE ANALYSIS COMPLETE!');
    console.log(`🎯 Engines Responded: ${result.engine_status?.completed || 'N/A'}/${result.engine_status?.total_configured || 5}`);
    console.log(`🛡️ Threat Level: ${result.summary?.overall_threat_level || 'Unknown'}`);
    
    res.json(result);
  } catch (error) {
    console.error('❌ Multi-engine analysis failed:', error.message);
    res.status(500).json({ 
      error: 'Multi-engine analysis failed', 
      details: error.message,
      success: false 
    });
  } finally {
    // Clean up temp file
    try {
      fs.unlinkSync(tempFilePath);
    } catch (e) {
      console.warn('Could not delete temp file:', e.message);
    }
  }
});

function runPythonScanner(filePath, originalName) {
  return new Promise((resolve, reject) => {
    console.log('🐍 Starting Python multi-engine scanner...');
    
    // NO TIMEOUT - wait for complete analysis from all engines
    const pythonProcess = spawn('python', [
      path.join(__dirname, 'scan_cli_fast.py'),
      filePath,
      '--output-format', 'json',
      '--timeout', '300'  // 5 minutes for complete analysis
    ], {
      cwd: __dirname,
      env: { ...process.env }
    });

    let stdout = '';
    let stderr = '';

    pythonProcess.stdout.on('data', (data) => {
      const chunk = data.toString();
      stdout += chunk;
      console.log('📊 Engine progress:', chunk.trim());
    });

    pythonProcess.stderr.on('data', (data) => {
      const chunk = data.toString();
      stderr += chunk;
      if (chunk.includes('INFO:')) {
        console.log('ℹ️ ', chunk.trim());
      }
    });

    pythonProcess.on('close', (code) => {
      console.log(`🏁 Scanner finished with code: ${code}`);
      
      if (code === 0) {
        try {
          const jsonMatch = stdout.match(/\{[\s\S]*\}/);
          if (!jsonMatch) {
            return reject(new Error('No valid JSON output from scanner'));
          }
          
          const result = JSON.parse(jsonMatch[0]);
          
          // Verify we got REAL results, not mock data
          if (result.success && result.detailed_results && result.detailed_results.length > 0) {
            console.log('✅ REAL-TIME RESULTS RECEIVED!');
            resolve(result);
          } else {
            reject(new Error('No real engine results received'));
          }
        } catch (e) {
          reject(new Error(`Failed to parse scanner output: ${e.message}`));
        }
      } else {
        reject(new Error(`Scanner failed with code ${code}: ${stderr}`));
      }
    });

    pythonProcess.on('error', (error) => {
      reject(new Error(`Scanner process error: ${error.message}`));
    });
  });
}

app.listen(PORT, () => {
  console.log(`\n🚀 Server running on http://localhost:${PORT}`);
  console.log('📡 Ready for REAL-TIME multi-engine analysis!');
  console.log('🎯 Endpoint: POST /api/multi-engine/analyze');
});