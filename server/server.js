require("dotenv").config();
const express = require("express");
const multer = require("multer");
const axios = require("axios");
const cors = require("cors");
const FormData = require("form-data");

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

    // 2. Poll for the analysis report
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

    // 3. Interpret the results
    const stats = analysisResult;
    const maliciousCount = stats.malicious || 0;
    const suspiciousCount = stats.suspicious || 0;

    let verdict = "Clean";
    if (maliciousCount > 0) {
      verdict = "Malicious";
    } else if (suspiciousCount > 0) {
      verdict = "Suspicious";
    }

    return res.json({
      verdict,
      malicious: maliciousCount,
      suspicious: suspiciousCount,
      total: Object.values(stats).reduce((a, b) => a + b, 0),
    });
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

app.listen(PORT, () => {
  console.log(`Server is running on http://localhost:${PORT} 🚀`);
});
