const path = require("path");
require("dotenv").config({ path: path.join(__dirname, '.env') });
const express = require("express");
const multer = require("multer");
const axios = require("axios");
const cors = require("cors");
const FormData = require("form-data");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");

const app = express();
const PORT = 5001;

// --- API Configuration Check ---
const apiKeys = {
  virustotal: process.env.VIRUSTOTAL_API_KEY,
  hybrid_analysis: process.env.HYBRID_ANALYSIS_API_KEY,
  otx: process.env.OTX_API_KEY,
  malwarebazaar: process.env.MALWAREBAZAAR_API_KEY,
  anyrun: process.env.ANYRUN_API_KEY
};

console.log("🛡️ NeuroSec Multi-Engine Malware Scanner");
console.log("==========================================");
console.log(`🔑 API Keys Status:`);
Object.entries(apiKeys).forEach(([name, key]) => {
  console.log(`   ${name}: ${key ? '✅ Loaded' : '❌ Missing'}`);
});
console.log("");

// --- Middleware ---
app.use(cors()); // Allow cross-origin requests
app.use(express.json());

// Set up multer for in-memory file storage
const storage = multer.memoryStorage();
const upload = multer({ storage: storage });

// --- VirusTotal API Configuration ---
const VT_API_KEY = process.env.VIRUSTOTAL_API_KEY;
const VT_UPLOAD_URL = "https://www.virustotal.com/api/v3/files";
const VT_ANALYSIS_URL = "https://www.virustotal.com/api/v3/analyses/";

// --- Multi-Engine Scanner Integration ---
async function runMultiEngineScanner(fileBuffer, originalName, useCache = true) {
  return new Promise((resolve, reject) => {
    console.log(`🔍 Starting multi-engine analysis for ${originalName}...`);
    
    // Set up timeout (3 minutes max for multi-engine)
    const timeout = setTimeout(() => {
      pythonProcess.kill('SIGTERM');
      console.log(`⏰ Multi-engine analysis timeout for ${originalName}`);
      reject(new Error(`Analysis timeout after 3 minutes for ${originalName}`));
    }, 180000); // 3 minutes - reduced from 5 minutes
    
    const config = {
      virustotal_api_key: VT_API_KEY,
      hybrid_analysis_api_key: process.env.HYBRID_ANALYSIS_API_KEY,
      anyrun_api_key: process.env.ANYRUN_API_KEY,
      otx_api_key: process.env.OTX_API_KEY,
      malwarebazaar_api_key: process.env.MALWAREBAZAAR_API_KEY,
      use_cache: useCache,
      cache_ttl: 86400 // 24 hours
    };
    
    const pythonProcess = spawn('python', [
      path.join(__dirname, 'scanner_bridge.py'),
      '--action', 'analyze_file',
      '--file_name', originalName,
      '--config', JSON.stringify(config),
      '--output', 'json',
      '--stdin'
    ]);
    
    // Send file data to Python process via stdin
    pythonProcess.stdin.write(fileBuffer);
    pythonProcess.stdin.end();
    
    let stdout = '';
    let stderr = '';
    
    pythonProcess.stdout.on('data', (data) => {
      stdout += data.toString();
    });
    
    pythonProcess.stderr.on('data', (data) => {
      stderr += data.toString();
    });
    
    pythonProcess.on('close', (code) => {
      clearTimeout(timeout); // Clear timeout when process finishes
      
      if (stderr) {
        console.error('Multi-engine scanner stderr:', stderr);
      }
      
      if (code === 0) {
        try {
          const result = JSON.parse(stdout);
          console.log(`✅ Multi-engine analysis completed - Threat Level: ${result.summary?.overall_threat_level || 'Unknown'}`);
          resolve(result);
        } catch (parseError) {
          console.error('Failed to parse multi-engine scanner output:', stdout);
          reject(new Error(`Scanner output parsing failed: ${parseError.message}`));
        }
      } else {
        console.error(`Multi-engine scanner exited with code ${code}`);
        console.error('Output:', stdout);
        reject(new Error(`Multi-engine scanner failed with exit code ${code}`));
      }
    });
    
    pythonProcess.on('error', (error) => {
      clearTimeout(timeout); // Clear timeout on error
      console.error('Failed to start multi-engine scanner:', error);
      reject(new Error(`Failed to start multi-engine scanner: ${error.message}`));
    });
  });
}

// --- Python Scanner Integration ---
async function runPythonScanner(fileBuffer, originalName) {
  return new Promise((resolve, reject) => {
    // Create a temporary file
    const tempDir = os.tmpdir();
    const tempFilePath = path.join(tempDir, `scan_${Date.now()}_${originalName}`);
    
    // Set up timeout (3 minutes max)
    const timeout = setTimeout(() => {
      pythonProcess.kill('SIGTERM');
      console.log(`⏰ Python scanner timeout for ${originalName}`);
      // Clean up temporary file
      try {
        fs.unlinkSync(tempFilePath);
      } catch (e) {
        console.warn('Could not delete temporary file:', e.message);
      }
      reject(new Error(`Scanner timeout after 3 minutes for ${originalName}`));
    }, 180000); // 3 minutes
    
    try {
      // Write buffer to temporary file
      fs.writeFileSync(tempFilePath, fileBuffer);
      
      // Run Python scanner
      const pythonProcess = spawn('python', [
        path.join(__dirname, 'scanner.py'),
        tempFilePath,
        '--output-format', 'json'
      ]);
      
      let stdout = '';
      let stderr = '';
      
      pythonProcess.stdout.on('data', (data) => {
        stdout += data.toString();
      });
      
      pythonProcess.stderr.on('data', (data) => {
        stderr += data.toString();
      });
      
      pythonProcess.on('close', (code) => {
        clearTimeout(timeout); // Clear timeout when process finishes
        
        // Clean up temporary file
        try {
          fs.unlinkSync(tempFilePath);
        } catch (e) {
          console.warn('Could not delete temporary file:', e.message);
        }
        
        if (code === 0) {
          try {
            const result = JSON.parse(stdout);
            resolve(result);
          } catch (e) {
            reject(new Error(`Failed to parse scanner output: ${e.message}`));
          }
        } else {
          reject(new Error(`Scanner failed with code ${code}: ${stderr}`));
        }
      });
      
      pythonProcess.on('error', (error) => {
        clearTimeout(timeout); // Clear timeout on error
        
        // Clean up temporary file
        try {
          fs.unlinkSync(tempFilePath);
        } catch (e) {
          console.warn('Could not delete temporary file:', e.message);
        }
        reject(new Error(`Failed to start scanner: ${error.message}`));
      });
      
    } catch (error) {
      reject(new Error(`Failed to create temporary file: ${error.message}`));
    }
  });
}

// --- Enhanced Analysis Function ---
async function enhancedAnalysis(vtResult, scannerResult, originalName) {
  // Use the enhanced scanner output format if available, otherwise fallback to legacy format
  const hasEnhancedFormat = scannerResult.virustotal && scannerResult.scanner && scannerResult.explainability;
  
  if (hasEnhancedFormat) {
    // Use the new enhanced format from Python scanner
    const analysis = {
      verdict: scannerResult.verdict,
      virustotal: {
        malicious: Math.max(vtResult.malicious, scannerResult.virustotal.malicious),
        suspicious: vtResult.suspicious,
        total: Math.max(vtResult.total, scannerResult.virustotal.total),
        threat_score: scannerResult.virustotal.threat_score,
        percentage: scannerResult.virustotal.percentage
      },
      scanner: {
        family: scannerResult.scanner.family,
        family_confidence: scannerResult.scanner.family_confidence,
        engine: scannerResult.scanner.engine,
        scan_date: scannerResult.scanner.scan_date,
        file_info: scannerResult.scanner.file_info
      },
      reasons: scannerResult.reasons || [],
      detailed_analysis: scannerResult.detailed_analysis || {},
      explainability: scannerResult.explainability || {}
    };
    
    // Enhance verdict with VirusTotal data
    if (vtResult.verdict === "Malicious" || vtResult.malicious > 0) {
      analysis.verdict = "Malicious";
      // Add VirusTotal detection to reasons if not already present
      const vtReason = {
        type: 'virustotal',
        category: 'detection',
        detail: `${vtResult.malicious} out of ${vtResult.total} VirusTotal engines flagged this file as malicious`,
        severity: 'high',
        confidence: 'high'
      };
      analysis.reasons.unshift(vtReason); // Add at beginning
    } else if (vtResult.verdict === "Suspicious" && analysis.verdict === "Clean") {
      analysis.verdict = "Suspicious";
    }
    
    return analysis;
    
  } else {
    // Legacy format for backward compatibility
    const analysis = {
      verdict: vtResult.verdict,
      virustotal: {
        malicious: vtResult.malicious,
        suspicious: vtResult.suspicious,
        total: vtResult.total,
        threat_score: vtResult.malicious * 5, // Approximate conversion
        percentage: vtResult.total > 0 ? Math.round((vtResult.malicious / vtResult.total) * 100) : 0
      },
      scanner: {
        family: scannerResult.family || 'Unknown',
        family_confidence: scannerResult.family_confidence || 0,
        engine: 'Legacy Scanner',
        scan_date: Math.floor(Date.now() / 1000).toString(),
        file_info: scannerResult.file_info || {}
      },
      reasons: [],
      detailed_analysis: {
        indicators: scannerResult.indicators || [],
        pe_analysis: scannerResult.pe_analysis || null,
        strings_count: scannerResult.strings_count || 0,
        summary: scannerResult.summary || {}
      },
      explainability: {
        why_flagged: "Analysis completed using legacy format",
        technical_details: `Found ${(scannerResult.indicators || []).length} indicators`,
        recommendation: "Consider upgrading scanner for enhanced analysis"
      }
    };
    
    // Enhance verdict based on both sources
    if (vtResult.verdict === "Malicious" || scannerResult.verdict === "malicious") {
      analysis.verdict = "Malicious";
    } else if (vtResult.verdict === "Suspicious" || scannerResult.verdict === "suspicious") {
      analysis.verdict = "Suspicious";
    } else {
      analysis.verdict = "Clean";
    }
    
    // Extract reasons from scanner indicators
    if (scannerResult.indicators) {
      for (const indicator of scannerResult.indicators) {
        analysis.reasons.push({
          type: indicator.type,
          category: indicator.category || 'general',
          detail: indicator.detail,
          severity: indicator.severity || 'medium',
          confidence: indicator.severity === 'high' ? 'high' : 'medium'
        });
      }
    }
    
    // Add VirusTotal-based reasons if malicious
    if (vtResult.malicious > 0) {
      analysis.reasons.unshift({
        type: 'virustotal',
        category: 'detection',
        detail: `${vtResult.malicious} out of ${vtResult.total} VirusTotal engines flagged this file as malicious`,
        severity: 'high',
        confidence: 'high'
      });
    }
    
    return analysis;
  }
}

// --- Routes ---
app.post("/api/upload", upload.single("file"), async (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: "No file uploaded." });
  }

  // Quick network connectivity check for VirusTotal
  const checkNetworkConnectivity = async () => {
    try {
      await axios.head('https://www.virustotal.com', { timeout: 5000 });
      return true;
    } catch (error) {
      console.log('VirusTotal connectivity check failed:', error.message);
      return false;
    }
  };

  const isVirusTotalReachable = await checkNetworkConnectivity();
  
  if (!isVirusTotalReachable) {
    console.log('VirusTotal is not reachable, using scanner-only mode');
    
    try {
      const scannerResult = await runPythonScanner(req.file.buffer, req.file.originalname);
      
      const mockVtResult = {
        verdict: "Offline Mode",
        malicious: 0,
        suspicious: 0,
        total: 0,
        error: "VirusTotal unavailable - using local scanner only"
      };
      
      const enhancedResult = await enhancedAnalysis(mockVtResult, scannerResult, req.file.originalname);
      return res.json(enhancedResult);
      
    } catch (scannerError) {
      console.error("Scanner error in offline mode:", scannerError.message);
      return res.status(500).json({ 
        error: "Analysis failed: Both VirusTotal and scanner unavailable",
        details: scannerError.message
      });
    }
  }

  try {
    const headers = { "x-apikey": VT_API_KEY };

    // Check if VirusTotal API key is available
    if (!VT_API_KEY || VT_API_KEY === 'your_virustotal_api_key_here') {
      console.log('VirusTotal API key not configured, using scanner-only mode');
      
      // Run only the Python scanner
      const scannerResult = await runPythonScanner(req.file.buffer, req.file.originalname);
      
      // Create a mock VirusTotal result
      const mockVtResult = {
        verdict: "Unknown",
        malicious: 0,
        suspicious: 0,
        total: 0
      };
      
      const enhancedResult = await enhancedAnalysis(mockVtResult, scannerResult, req.file.originalname);
      return res.json(enhancedResult);
    }

    // 1. Upload the file to VirusTotal
    console.log(`Uploading ${req.file.originalname} to VirusTotal...`);
    const formData = new FormData();
    formData.append("file", req.file.buffer, req.file.originalname);

    const uploadResponse = await axios.post(VT_UPLOAD_URL, formData, {
      headers: { ...formData.getHeaders(), ...headers },
      timeout: 30000 // 30 second timeout for upload
    });

    const analysisId = uploadResponse.data.data.id;
    const analysisUrl = VT_ANALYSIS_URL + analysisId;
    console.log(`Analysis ID: ${analysisId}`);

    // 2. Poll for the VirusTotal analysis report with timeout
    let analysisResult;
    const maxPollingTime = 180000; // 3 minutes max
    const pollingInterval = 15000; // 15 seconds
    const maxAttempts = Math.floor(maxPollingTime / pollingInterval);
    let attempts = 0;

    while (attempts < maxAttempts) {
      try {
        console.log(`Polling attempt ${attempts + 1}/${maxAttempts}...`);
        const reportResponse = await axios.get(analysisUrl, { 
          headers,
          timeout: 10000 // 10 second timeout for each poll
        });
        const reportData = reportResponse.data.data;

        if (reportData.attributes.status === "completed") {
          analysisResult = reportData.attributes.stats;
          console.log('VirusTotal analysis completed!');
          break; // Exit loop once analysis is complete
        }

        attempts++;
        if (attempts < maxAttempts) {
          console.log(`Analysis status: ${reportData.attributes.status}, waiting 15 seconds...`);
          await new Promise((resolve) => setTimeout(resolve, pollingInterval));
        }
      } catch (pollError) {
        console.error(`Polling error on attempt ${attempts + 1}:`, pollError.message);
        attempts++;
        if (attempts < maxAttempts) {
          await new Promise((resolve) => setTimeout(resolve, pollingInterval));
        }
      }
    }

    // If VirusTotal analysis timed out, fall back to scanner-only
    if (!analysisResult) {
      console.log('VirusTotal analysis timed out, falling back to scanner-only mode');
      
      const scannerResult = await runPythonScanner(req.file.buffer, req.file.originalname);
      
      const mockVtResult = {
        verdict: "Timeout",
        malicious: 0,
        suspicious: 0,
        total: 0,
        error: "VirusTotal analysis timed out"
      };
      
      const enhancedResult = await enhancedAnalysis(mockVtResult, scannerResult, req.file.originalname);
      return res.json(enhancedResult);
    }

    // 3. Interpret the VirusTotal results
    const stats = analysisResult;
    const maliciousCount = stats.malicious || 0;
    const suspiciousCount = stats.suspicious || 0;

    let vtVerdict = "Clean";
    if (maliciousCount > 0) {
      vtVerdict = "Malicious";
    } else if (suspiciousCount > 0) {
      vtVerdict = "Suspicious";
    }

    const vtResult = {
      verdict: vtVerdict,
      malicious: maliciousCount,
      suspicious: suspiciousCount,
      total: Object.values(stats).reduce((a, b) => a + b, 0),
    };

    // 4. Run Python scanner in parallel
    let scannerResult;
    try {
      console.log(`Running Python scanner on ${req.file.originalname}...`);
      scannerResult = await runPythonScanner(req.file.buffer, req.file.originalname);
      console.log(`Scanner completed for ${req.file.originalname}`);
    } catch (scannerError) {
      console.error("Scanner error:", scannerError.message);
      // Fallback to basic result if scanner fails
      scannerResult = {
        verdict: 'unknown',
        family: 'Unknown',
        family_confidence: 0,
        indicators: [],
        error: scannerError.message
      };
    }

    // 5. Combine results and provide enhanced analysis
    const enhancedResult = await enhancedAnalysis(vtResult, scannerResult, req.file.originalname);

    return res.json(enhancedResult);

  } catch (error) {
    console.error(
      "Error during file analysis:",
      error.response ? error.response.data : error.message
    );

    // Handle specific network errors
    if (error.code === 'ENOTFOUND' || error.code === 'ECONNREFUSED' || error.message.includes('getaddrinfo')) {
      console.log('Network error detected, falling back to scanner-only mode');
      
      try {
        // Run only the Python scanner as fallback
        const scannerResult = await runPythonScanner(req.file.buffer, req.file.originalname);
        
        const mockVtResult = {
          verdict: "Network Error",
          malicious: 0,
          suspicious: 0,
          total: 0,
          error: "VirusTotal unavailable - network connectivity issue"
        };
        
        const enhancedResult = await enhancedAnalysis(mockVtResult, scannerResult, req.file.originalname);
        return res.json(enhancedResult);
        
      } catch (scannerError) {
        console.error("Scanner fallback failed:", scannerError.message);
        return res.status(500).json({ 
          error: "Analysis failed: VirusTotal unreachable and scanner error",
          details: scannerError.message
        });
      }
    }

    // Handle VirusTotal API errors
    if (error.response?.status === 401) {
      return res.status(401).json({ 
        error: "Invalid VirusTotal API key. Please check your configuration." 
      });
    }

    if (error.response?.status === 429) {
      return res.status(429).json({ 
        error: "VirusTotal API rate limit exceeded. Please try again later." 
      });
    }

    return res
      .status(500)
      .json({ 
        error: "An error occurred during analysis",
        details: error.message 
      });
  }
});

// Test endpoint for scanner-only analysis (bypasses VirusTotal)
app.post("/api/test-scanner", upload.single("file"), async (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: "No file uploaded." });
  }

  try {
    console.log(`Testing scanner with ${req.file.originalname}...`);
    
    // Run only the Python scanner (skip VirusTotal)
    const scannerResult = await runPythonScanner(req.file.buffer, req.file.originalname);
    
    // Create a mock VirusTotal result for testing
    const mockVtResult = {
      verdict: "Unknown",
      malicious: 0,
      suspicious: 0,
      total: 0
    };
    
    // Combine results
    const enhancedResult = await enhancedAnalysis(mockVtResult, scannerResult, req.file.originalname);
    
    return res.json(enhancedResult);
    
  } catch (error) {
    console.error("Scanner test error:", error.message);
    return res.status(500).json({ error: "Scanner test failed: " + error.message });
  }
});

// --- NEW: Multi-Engine Analysis Endpoints ---

// Multi-engine file analysis (enhanced version)
app.post("/api/multi-engine/analyze", upload.single("file"), async (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: "No file uploaded." });
  }
  
  try {
    console.log(`🚀 Multi-engine analysis requested for ${req.file.originalname}`);
    
    // Use new multi-engine scanner
    const result = await runMultiEngineScanner(req.file.buffer, req.file.originalname, true);
    
    // Add legacy compatibility fields for existing frontend
    const legacyFormat = {
      ...result,
      // Map new format to old format for backward compatibility
      virustotal: {
        verdict: result.summary?.overall_threat_level === "High" || result.summary?.overall_threat_level === "Critical" ? "Malicious" : 
                result.summary?.overall_threat_level === "Medium" ? "Suspicious" : "Clean",
        malicious: result.summary?.malicious_sources || 0,
        suspicious: result.summary?.suspicious_sources || 0,
        total: result.summary?.total_sources || 0,
        threat_score: result.summary?.threat_score || 0
      },
      scanner: {
        verdict: result.summary?.overall_threat_level?.toLowerCase() || "unknown",
        family: result.insights?.malware_families?.[0] || "Unknown",
        family_confidence: 0.9,
        file_info: {
          sha256: result.sha256,
          blake3: result.blake3,
          size: result.file_size || 0
        }
      }
    };
    
    return res.json(legacyFormat);
    
  } catch (error) {
    console.error("Multi-engine analysis error:", error.message);
    
    // Fallback to legacy analysis
    try {
      console.log("🔄 Falling back to legacy analysis...");
      
      // Check if VirusTotal is available
      if (!VT_API_KEY || VT_API_KEY === 'your_virustotal_api_key_here') {
        // API key not configured - return error
        return res.status(500).json({ 
          error: "Multi-engine analysis unavailable. Please use Fast Mode or check system configuration.",
          fallback_available: true
        });
      } else {
        // VirusTotal available - use scanner-only mode as fallback
        const scannerResult = await runPythonScanner(req.file.buffer, req.file.originalname);
        const mockVtResult = {
          verdict: "Unknown",
          malicious: 0,
          suspicious: 0,
          total: 0
        };
        const enhancedResult = await enhancedAnalysis(mockVtResult, scannerResult, req.file.originalname);
        return res.json(enhancedResult);
      }
    } catch (fallbackError) {
      return res.status(500).json({ 
        error: "Both multi-engine and fallback analysis failed: " + fallbackError.message 
      });
    }
  }
});

// Hash-only analysis endpoint
app.post("/api/multi-engine/analyze-hash", async (req, res) => {
  const { hash, hash_type = "sha256" } = req.body;
  
  if (!hash) {
    return res.status(400).json({ error: "Hash value required." });
  }
  
  try {
    console.log(`🔍 Hash analysis requested for ${hash_type}: ${hash.substring(0, 16)}...`);
    
    const config = {
      virustotal_api_key: VT_API_KEY,
      hybrid_analysis_api_key: process.env.HYBRID_ANALYSIS_API_KEY,
      anyrun_api_key: process.env.ANYRUN_API_KEY,
      otx_api_key: process.env.OTX_API_KEY,
      use_cache: true
    };
    
    const pythonProcess = spawn('python', [
      path.join(__dirname, 'scanner_bridge.py'),
      '--action', 'analyze_hash',
      '--hash', hash,
      '--hash_type', hash_type,
      '--config', JSON.stringify(config),
      '--output', 'json'
    ]);
    
    let stdout = '';
    let stderr = '';
    
    pythonProcess.stdout.on('data', (data) => {
      stdout += data.toString();
    });
    
    pythonProcess.stderr.on('data', (data) => {
      stderr += data.toString();
    });
    
    pythonProcess.on('close', (code) => {
      if (code === 0) {
        try {
          const result = JSON.parse(stdout);
          console.log(`✅ Hash analysis completed - Threat Level: ${result.summary?.overall_threat_level || 'Unknown'}`);
          return res.json(result);
        } catch (parseError) {
          console.error('Failed to parse hash analysis output:', stdout);
          return res.status(500).json({ error: "Hash analysis parsing failed" });
        }
      } else {
        console.error(`Hash analysis failed with code ${code}`);
        return res.status(500).json({ error: "Hash analysis failed" });
      }
    });
    
  } catch (error) {
    console.error("Hash analysis error:", error.message);
    return res.status(500).json({ error: "Hash analysis failed: " + error.message });
  }
});

// Scanner status endpoint
app.get("/api/multi-engine/status", async (req, res) => {
  try {
    const config = {
      virustotal_api_key: VT_API_KEY,
      hybrid_analysis_api_key: process.env.HYBRID_ANALYSIS_API_KEY,
      anyrun_api_key: process.env.ANYRUN_API_KEY,
      otx_api_key: process.env.OTX_API_KEY
    };
    
    const pythonProcess = spawn('python', [
      path.join(__dirname, 'scanner_bridge.py'),
      '--action', 'status',
      '--config', JSON.stringify(config),
      '--output', 'json'
    ]);
    
    let stdout = '';
    
    pythonProcess.stdout.on('data', (data) => {
      stdout += data.toString();
    });
    
    pythonProcess.on('close', (code) => {
      if (code === 0) {
        try {
          const result = JSON.parse(stdout);
          return res.json(result);
        } catch (parseError) {
          return res.status(500).json({ error: "Status parsing failed" });
        }
      } else {
        return res.status(500).json({ error: "Status check failed" });
      }
    });
    
  } catch (error) {
    console.error("Status check error:", error.message);
    return res.status(500).json({ error: "Status check failed: " + error.message });
  }
});

// Health check endpoint
app.get("/api/multi-engine/health", async (req, res) => {
  try {
    const config = {
      virustotal_api_key: VT_API_KEY,
      hybrid_analysis_api_key: process.env.HYBRID_ANALYSIS_API_KEY,
      anyrun_api_key: process.env.ANYRUN_API_KEY,
      otx_api_key: process.env.OTX_API_KEY,
      malwarebazaar_api_key: process.env.MALWAREBAZAAR_API_KEY
    };
    
    const pythonProcess = spawn('python', [
      path.join(__dirname, 'scanner_bridge.py'),
      '--action', 'health_check',
      '--config', JSON.stringify(config),
      '--output', 'json'
    ]);
    
    let stdout = '';
    
    pythonProcess.stdout.on('data', (data) => {
      stdout += data.toString();
    });
    
    pythonProcess.on('close', (code) => {
      if (code === 0) {
        try {
          const result = JSON.parse(stdout);
          return res.json(result);
        } catch (parseError) {
          return res.status(500).json({ error: "Health check parsing failed" });
        }
      } else {
        return res.status(500).json({ error: "Health check failed" });
      }
    });
    
  } catch (error) {
    console.error("Health check error:", error.message);
    return res.status(500).json({ error: "Health check failed: " + error.message });
  }
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server is running on http://localhost:${PORT} 🚀`);
  console.log(`🔧 Multi-engine scanner endpoints available:`);
  console.log(`   POST /api/multi-engine/analyze - Enhanced file analysis`);
  console.log(`   POST /api/multi-engine/analyze-hash - Hash-only analysis`);
  console.log(`   GET  /api/multi-engine/status - Engine status`);
  console.log(`   GET  /api/multi-engine/health - Health check`);
  console.log(`📡 Server bound to all interfaces (0.0.0.0:${PORT})`);
});
