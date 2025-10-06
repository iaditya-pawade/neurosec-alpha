require("dotenv").config();
const express = require("express");
const multer = require("multer");
const axios = require("axios");
const cors = require("cors");
const FormData = require("form-data");
const { spawn } = require("child_process");
const fs = require("fs");
const path = require("path");
const os = require("os");

const app = express();
const PORT = 5001;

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

// --- Python Scanner Integration ---
async function runPythonScanner(fileBuffer, originalName) {
  return new Promise((resolve, reject) => {
    // Create a temporary file
    const tempDir = os.tmpdir();
    const tempFilePath = path.join(tempDir, `scan_${Date.now()}_${originalName}`);
    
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

  try {
    const headers = { "x-apikey": VT_API_KEY };

    // 1. Upload the file to VirusTotal
    const formData = new FormData();
    formData.append("file", req.file.buffer, req.file.originalname);

    const uploadResponse = await axios.post(VT_UPLOAD_URL, formData, {
      headers: { ...formData.getHeaders(), ...headers },
    });

    const analysisId = uploadResponse.data.data.id;
    const analysisUrl = VT_ANALYSIS_URL + analysisId;

    // 2. Poll for the VirusTotal analysis report
    let analysisResult;
    while (true) {
      const reportResponse = await axios.get(analysisUrl, { headers });
      const reportData = reportResponse.data.data;

      if (reportData.attributes.status === "completed") {
        analysisResult = reportData.attributes.stats;
        break; // Exit loop once analysis is complete
      }

      // Wait for 15 seconds before checking again to respect API rate limits
      await new Promise((resolve) => setTimeout(resolve, 15000));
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
    return res
      .status(500)
      .json({ error: "An error occurred during analysis." });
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

app.listen(PORT, () => {
  console.log(`Server is running on http://localhost:${PORT} 🚀`);
});
