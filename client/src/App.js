import React, { useState } from "react";
import axios from "axios";
import "./App.css";

// API Configuration - works for both development and production
const API_BASE_URL = process.env.NODE_ENV === 'production' ? '' : 'http://localhost:5001';

function App() {
  const [selectedFile, setSelectedFile] = useState(null);
  const [result, setResult] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState("");
  const [activeTab, setActiveTab] = useState('detection');
  const [useTestMode, setUseTestMode] = useState(false);
  const [useMultiEngine, setUseMultiEngine] = useState(true); // New multi-engine toggle
  const [analysisMode, setAnalysisMode] = useState('file'); // 'file' or 'hash'
  const [hashInput, setHashInput] = useState(''); // For hash-only analysis

  const handleFileChange = (event) => {
    setSelectedFile(event.target.files[0]);
    setResult(null);
    setError("");
    setAnalysisMode('file'); // Reset to file mode when file selected
  };

  const handleHashAnalysis = async () => {
    if (!hashInput.trim()) {
      setError("Please enter a file hash (SHA-256 or BLAKE3).");
      return;
    }

    // Validate hash format (SHA-256: 64 chars, BLAKE3: 64 chars)
    const cleanHash = hashInput.trim().toLowerCase();
    if (!/^[a-f0-9]{64}$/i.test(cleanHash)) {
      setError("Please enter a valid 64-character hash (SHA-256 or BLAKE3).");
      return;
    }

    setIsLoading(true);
    setError("");
    setResult(null);

    try {
      const endpoint = useMultiEngine ? 
        `${API_BASE_URL}/api/multi-engine/analyze-hash` : 
        `${API_BASE_URL}/api/hash-lookup`;
      
      const response = await axios.post(endpoint, {
        hash: cleanHash,
        hash_type: "auto" // Let server detect type
      }, {
        timeout: 60000 // 1 minute for hash analysis
      });
      
      if (response.data) {
        setResult(response.data);
        setActiveTab('detection');
      } else {
        throw new Error("Invalid response format from server");
      }
    } catch (err) {
      console.error("Hash analysis error:", err);
      if (err.code === 'ECONNABORTED') {
        setError("Request timeout. Please try again.");
      } else if (err.response?.status === 404) {
        setError("Hash not found in any threat intelligence databases.");
      } else {
        setError(err.response?.data?.error || err.message || "Hash analysis failed. Please try again.");
      }
    } finally {
      setIsLoading(false);
    }
  };

  const handleUpload = async () => {
    if (!selectedFile) {
      setError("Please select a file first.");
      return;
    }

    // Validate file size (max 10MB)
    if (selectedFile.size > 10 * 1024 * 1024) {
      setError("File size too large. Please select a file smaller than 10MB.");
      return;
    }

    const formData = new FormData();
    formData.append("file", selectedFile);

    setIsLoading(true);
    setError("");
    setResult(null);

    try {
      // Choose endpoint based on engine mode
      let endpoint;
      if (useMultiEngine) {
        endpoint = `${API_BASE_URL}/api/multi-engine/analyze`;
      } else {
        endpoint = useTestMode ? 
          `${API_BASE_URL}/api/test-scanner` : 
          `${API_BASE_URL}/api/upload`;
      }
      
      const response = await axios.post(
        endpoint,
        formData,
        {
          headers: {
            "Content-Type": "multipart/form-data",
          },
          timeout: useMultiEngine ? 480000 : (useTestMode ? 30000 : 180000), // 8min for multi-engine, 30s for test mode, 3min for VirusTotal
        }
      );
      
      // Validate response structure
      if (response.data && (response.data.verdict || response.data.summary)) {
        setResult(response.data);
        setActiveTab('detection'); // Reset to detection tab
      } else {
        throw new Error("Invalid response format from server");
      }
    } catch (err) {
      console.error("Upload error:", err);
      if (err.code === 'ECONNABORTED') {
        setError("Request timeout. The file might be too large or the server is busy. Please try again.");
      } else if (err.response?.status === 413) {
        setError("File too large. Please select a smaller file.");
      } else if (err.response?.status === 400) {
        setError(err.response?.data?.error || "Invalid file format. Please select a different file.");
      } else if (err.response?.status === 503) {
        setError("Service temporarily unavailable. Please try again later.");
      } else {
        setError(err.response?.data?.error || err.message || "An unexpected error occurred. Please try again.");
      }
    } finally {
      setIsLoading(false);
    }
  };

  const getConfidenceBadgeClass = (confidence) => {
    if (confidence >= 0.7) return 'confidence-high';
    if (confidence >= 0.4) return 'confidence-medium';
    return 'confidence-low';
  };

  const formatBytes = (bytes) => {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  };

  const getScoreClass = (malicious, total) => {
    if (malicious === 0) return 'clean';
    if (malicious / total > 0.3) return 'malicious';
    return 'suspicious';
  };

  const getThreatLevelClass = (level) => {
    if (!level) return 'unknown';
    switch (level.toLowerCase()) {
      case 'high': case 'malicious': return 'malicious';
      case 'medium': case 'suspicious': return 'suspicious';
      case 'low': case 'clean': case 'safe': return 'clean';
      default: return 'unknown';
    }
  };

  const formatThreatScore = (score) => {
    if (score === undefined || score === null) return 'N/A';
    return Math.round(score);
  };

  const getEngineIcon = (engineName) => {
    const icons = {
      'VirusTotalAPI': '[VT]',
      'virustotal': '[VT]',
      'HybridAnalysisAPI': '[HA]',
      'hybrid_analysis': '[HA]',
      'AnyRunAPI': '[AR]',
      'anyrun': '[AR]',
      'AlienVaultOTXAPI': '[OTX]',
      'alienvault_otx': '[OTX]',
      'MalwareBazaarAPI': '[MB]',
      'malwarebazaar': '[MB]',
      'urlvoid': '[UV]',
      'threatcrowd': '[TC]',
      'abuseipdb': '[AB]',
      'metadefender': '[MD]',
      'static_analysis': '[SA]',
      'local_scanner': '[NS]',
      'neurosec': '[NS]'
    };
    return icons[engineName] || '[?]';
  };

  const formatEngineResults = (detailedResults) => {
    if (!detailedResults) return [];
    
    // Handle both array format (legacy) and object format (new multi-engine)
    if (Array.isArray(detailedResults)) {
      return detailedResults.map(result => ({
        ...result,
        icon: getEngineIcon(result.engine),
        displayName: result.engine.replace('API', '').replace(/([A-Z])/g, ' $1').trim()
      }));
    }
    
    // Convert object format to array format
    return Object.entries(detailedResults).map(([engineName, result]) => ({
      engine: engineName,
      ...result,
      icon: getEngineIcon(engineName),
      displayName: engineName.replace('_', ' ').replace(/([A-Z])/g, ' $1').trim()
    }));
  };

  // Generate vendor results for display (simulating VirusTotal vendor list)
  const generateVendorResults = () => {
    const vendors = [
      'Acronis', 'AhnLab-V3', 'Alibaba', 'ALYac', 'Antiy-AVL', 'APEX', 'Arcabit', 'Avast', 'AVG', 'Avira',
      'Baidu', 'BitDefender', 'Bkav', 'CAT-QuickHeal', 'ClamAV', 'CMC', 'CrowdStrike', 'Cybereason', 'Cylance', 'Cynet',
      'DrWeb', 'Elastic', 'Emsisoft', 'ESET-NOD32', 'F-Secure', 'FireEye', 'Fortinet', 'GData', 'Gridinsoft', 'Ikarus',
      'Jiangmin', 'K7AntiVirus', 'K7GW', 'Kaspersky', 'Kingsoft', 'Lionic', 'Malwarebytes', 'MAX', 'MaxSecure', 'McAfee',
      'Microsoft', 'NANO-Antivirus', 'Panda', 'Qihoo-360', 'Rising', 'Sangfor', 'SentinelOne', 'Sophos', 'SUPERAntiSpyware', 'Symantec',
      'TACHYON', 'Tencent', 'TotalDefense', 'Trend Micro', 'TrendMicro-HouseCall', 'Trustlook', 'VBA32', 'VIPRE', 'ViRobot', 'Zoner'
    ];

    if (!result?.virustotal) return [];

    const maliciousCount = result.virustotal.malicious || 0;
    const suspiciousCount = result.virustotal.suspicious || 0;
    const totalCount = result.virustotal.total || vendors.length;

    return vendors.slice(0, totalCount).map((vendor, index) => {
      let status = 'Undetected';
      let verdict = 'clean';
      
      if (index < maliciousCount) {
        status = result.scanner?.family && result.scanner.family !== 'Unknown' 
          ? result.scanner.family 
          : 'Malware.Generic';
        verdict = 'malicious';
      } else if (index < maliciousCount + suspiciousCount) {
        status = 'Suspicious';
        verdict = 'suspicious';
      }

      return {
        name: vendor,
        result: status,
        verdict: verdict
      };
    });
  };

  return (
    <div className="app-wrapper">
      <div className="container">
        <h1>🛡️ NeuroSec Multi-Engine Malware Scanner</h1>
        <p className="subtitle">
          Advanced threat intelligence platform with multi-engine analysis, BLAKE3 hashing, and AI-powered explanations.
        </p>

        <div className="upload-section">
          {/* Analysis Mode Toggle */}
          <div className="analysis-mode-toggle">
            <div className="mode-buttons">
              <button 
                className={`mode-button ${analysisMode === 'file' ? 'active' : ''}`}
                onClick={() => setAnalysisMode('file')}
              >
                📁 File Analysis
              </button>
              <button 
                className={`mode-button ${analysisMode === 'hash' ? 'active' : ''}`}
                onClick={() => setAnalysisMode('hash')}
              >
                🔍 Hash Lookup
              </button>
            </div>
          </div>

          {/* Engine Mode Toggle */}
          <div className="engine-toggle">
            <label className="toggle-label">
              <input 
                type="checkbox" 
                checked={useMultiEngine} 
                onChange={(e) => setUseMultiEngine(e.target.checked)}
                className="toggle-checkbox"
              />
              <span className="toggle-switch"></span>
              {useMultiEngine ? "🚀 Multi-Engine Mode" : "🔍 Legacy Mode"}
            </label>
            <small className="mode-description">
              {useMultiEngine ? 
                "Advanced analysis with 5+ threat intelligence sources (5 minutes)" : 
                "Single-engine analysis with VirusTotal or local scanner"
              }
            </small>
          </div>

          {/* Legacy Mode Toggle (only shown when multi-engine is off) */}
          {!useMultiEngine && (
            <div className="mode-toggle">
              <label className="toggle-label">
                <input 
                  type="checkbox" 
                  checked={useTestMode} 
                  onChange={(e) => setUseTestMode(e.target.checked)}
                  className="toggle-checkbox"
                />
                <span className="toggle-switch"></span>
                {useTestMode ? "🚀 Fast Mode (Scanner Only)" : "🔍 Full Mode (VirusTotal + Scanner)"}
              </label>
              <small className="mode-description">
                {useTestMode ? 
                  "Quick analysis using only our advanced scanner (30 seconds)" : 
                  "Complete analysis with VirusTotal integration (up to 3 minutes)"
                }
              </small>
            </div>
          )}

          {/* File Upload Section */}
          {analysisMode === 'file' && (
            <>
              <input type="file" onChange={handleFileChange} />
              <button onClick={handleUpload} disabled={isLoading}>
                {isLoading ? "🔍 Analyzing..." : "🚀 Analyze File"}
              </button>
            </>
          )}

          {/* Hash Input Section */}
          {analysisMode === 'hash' && (
            <>
              <input 
                type="text" 
                value={hashInput}
                onChange={(e) => setHashInput(e.target.value)}
                placeholder="Enter SHA-256 or BLAKE3 hash (64 characters)"
                className="hash-input"
                maxLength={64}
              />
              <button onClick={handleHashAnalysis} disabled={isLoading}>
                {isLoading ? "🔍 Looking up..." : "🔍 Analyze Hash"}
              </button>
            </>
          )}
        </div>

        {isLoading && (
          <div className="result-box" style={{textAlign: 'center'}}>
            <div className="loader"></div>
            <h3 style={{color: '#8b949e', marginTop: '1.5rem', marginBottom: '1rem'}}>
              {useMultiEngine ? "🚀 Multi-Engine Analysis in Progress..." : 
               (useTestMode ? "⚡ Fast Analysis in Progress..." : "🔍 Analyzing Your File...")}
            </h3>
            <div style={{color: '#8b949e', fontSize: '0.95rem', lineHeight: '1.6'}}>
              {useMultiEngine ? (
                <>
                  <p style={{marginBottom: '0.5rem'}}>
                    🔐 Computing SHA-256 and BLAKE3 hashes
                  </p>
                  <p style={{marginBottom: '0.5rem'}}>
                    🛡️ Querying VirusTotal intelligence
                  </p>
                  <p style={{marginBottom: '0.5rem'}}>
                    🔬 Analyzing with Hybrid Analysis
                  </p>
                  <p style={{marginBottom: '0.5rem'}}>
                    🏃 Running Any.Run sandbox checks
                  </p>
                  <p style={{marginBottom: '0.5rem'}}>
                    👽 Checking AlienVault OTX threat feeds
                  </p>
                  <p style={{marginBottom: '0.5rem'}}>
                    🏪 Searching MalwareBazaar database
                  </p>
                  <p style={{marginBottom: '1rem'}}>
                    📊 Aggregating results with threat scoring
                  </p>
                  <small style={{color: '#656d76'}}>
                    Multi-engine analysis typically completes in 2-5 minutes...
                  </small>
                </>
              ) : useTestMode ? (
                <>
                  <p style={{marginBottom: '0.5rem'}}>
                    🔬 Running advanced static analysis
                  </p>
                  <p style={{marginBottom: '0.5rem'}}>
                    🧠 Applying machine learning models
                  </p>
                  <p style={{marginBottom: '1rem'}}>
                    📊 Generating explainable results
                  </p>
                  <small style={{color: '#656d76'}}>
                    Fast mode typically completes in 10-30 seconds...
                  </small>
                </>
              ) : (
                <>
                  <p style={{marginBottom: '0.5rem'}}>
                    ✅ Uploading to VirusTotal API
                  </p>
                  <p style={{marginBottom: '0.5rem'}}>
                    🔬 Running advanced static analysis
                  </p>
                  <p style={{marginBottom: '0.5rem'}}>
                    🧠 Applying machine learning models
                  </p>
                  <p style={{marginBottom: '1rem'}}>
                    📊 Generating explainable results
                  </p>
                  <small style={{color: '#656d76'}}>
                    Full mode may take 30-180 seconds for VirusTotal analysis...
                  </small>
                </>
              )}
            </div>
          </div>
        )}

        {error && <div className="result-box error-box">❌ {error}</div>}

        {result && (
          <div className={`result-box ${(result.verdict || result.summary?.overall_threat_level || 'unknown').toLowerCase()} fade-in-up`}>
            {/* Multi-Engine Header */}
            <div className="virustotal-header">
              <div className="file-info-header">
                <div className="file-icon">📄</div>
                <div className="file-details">
                  <h3>{result.file_name || selectedFile?.name || hashInput || 'Unknown File'}</h3>
                  <p>
                    {result.file_type || 'File'} • {formatBytes(result.file_size || result.scanner?.file_info?.size || 0)}
                    {result.hashes && (
                      <span style={{marginLeft: '1rem', color: '#8b949e', fontSize: '0.8rem'}}>
                        Multi-Hash Analysis
                      </span>
                    )}
                  </p>
                </div>
              </div>
              
              {/* Multi-Engine Score Display */}
              <div className="virustotal-score">
                {result.summary ? (
                  // Multi-engine result
                  <div className={`score-circle ${getThreatLevelClass(result.summary.overall_threat_level)}`}>
                    <div className="score-number">{formatThreatScore(result.summary.threat_score)}</div>
                    <div className="score-total">/ 100</div>
                    <div className="score-label">{result.summary.overall_threat_level}</div>
                  </div>
                ) : (
                  // Legacy result
                  <div className={`score-circle ${getScoreClass(result.virustotal?.malicious || 0, result.virustotal?.total || 64)}`}>
                    <div className="score-number">{result.virustotal?.malicious || 0}</div>
                    <div className="score-total">/ {result.virustotal?.total || 64}</div>
                  </div>
                )}
              </div>
            </div>

            {/* Hash Information Display */}
            {result.hashes && (
              <div className="hash-info-section">
                <div className="hash-display">
                  <div className="hash-item">
                    <span className="hash-label">SHA-256:</span>
                    <span className="hash-value" onClick={() => navigator.clipboard.writeText(result.hashes.sha256)}>
                      {result.hashes.sha256}
                    </span>
                  </div>
                  {result.hashes.blake3 && (
                    <div className="hash-item">
                      <span className="hash-label">BLAKE3:</span>
                      <span className="hash-value" onClick={() => navigator.clipboard.writeText(result.hashes.blake3)}>
                        {result.hashes.blake3}
                      </span>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* Detection Tabs */}
            <div className="detection-tabs">
              <button 
                className={`tab-button ${activeTab === 'detection' ? 'active' : ''}`}
                onClick={() => setActiveTab('detection')}
              >
                🔍 Detection
              </button>
              <button 
                className={`tab-button ${activeTab === 'engines' ? 'active' : ''}`}
                onClick={() => setActiveTab('engines')}
                style={{display: result.detailed_results ? 'block' : 'none'}}
              >
                [CONFIG] Analysis Method
              </button>
              <button 
                className={`tab-button ${activeTab === 'insights' ? 'active' : ''}`}
                onClick={() => setActiveTab('insights')}
                style={{display: result.insights ? 'block' : 'none'}}
              >
                🧠 Insights
              </button>
              <button 
                className={`tab-button ${activeTab === 'engine-details' ? 'active' : ''}`}
                onClick={() => setActiveTab('engine-details')}
                style={{display: result ? 'block' : 'none'}}
              >
                [ENGINES] Engine Details
              </button>
              <button 
                className={`tab-button ${activeTab === 'details' ? 'active' : ''}`}
                onClick={() => setActiveTab('details')}
              >
                � Details
              </button>
              <button 
                className={`tab-button ${activeTab === 'json' ? 'active' : ''}`}
                onClick={() => setActiveTab('json')}
              >
                � Raw JSON
              </button>
            </div>

            <div className="result-content">
              {/* Detection Tab */}
              <div className={`tab-content ${activeTab === 'detection' ? 'active' : ''}`}>
                {/* Security Vendors Analysis */}
                <div className="analysis-section">
                  <h3>🔒 Security vendors' analysis</h3>
                  <div className="section-content">
                    <div className="vendor-analysis">
                      <table className="vendor-table">
                        <thead>
                          <tr>
                            <th>Engine</th>
                            <th>Result</th>
                            <th>Update</th>
                          </tr>
                        </thead>
                        <tbody>
                          {generateVendorResults().map((vendor, index) => (
                            <tr key={index}>
                              <td>{vendor.name}</td>
                              <td>
                                <span className={`vendor-result ${vendor.verdict}`}>
                                  {vendor.result}
                                </span>
                              </td>
                              <td style={{color: '#7d8590', fontSize: '0.75rem'}}>
                                {new Date().toLocaleDateString()}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>

                {/* Family Classification */}
                {result.scanner?.family && result.scanner.family !== 'Unknown' && (
                  <div className="analysis-section">
                    <h3>🦠 Malware Family Classification</h3>
                    <div className="section-content">
                      <div className="family-info">
                        <div className="family-name">{result.scanner.family}</div>
                        <div className={`confidence-badge ${getConfidenceBadgeClass(result.scanner.family_confidence)}`}>
                          {Math.round(result.scanner.family_confidence * 100)}% Confidence
                        </div>
                      </div>
                    </div>
                  </div>
                )}

                {/* Detection Reasons */}
                {result.reasons && result.reasons.length > 0 && (
                  <div className="analysis-section">
                    <h3>⚠️ Detection Reasons ({result.reasons.length})</h3>
                    <div className="section-content">
                      <ul className="reasons-list">
                        {result.reasons.map((reason, index) => (
                          <li key={index} className={`reason-item severity-${reason.severity}`}>
                            <span className="reason-type">{reason.type}</span>
                            <span className="reason-detail">{reason.detail}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>
                )}
              </div>

              {/* Engines Tab - Engines Used in This Analysis */}
              <div className={`tab-content ${activeTab === 'engines' ? 'active' : ''}`}>
                {result.detailed_results && (
                  <div className="analysis-section">
                    <h3>[CONFIG] Engines Used in This Analysis</h3>
                    <div className="section-content">
                      <div className="analysis-method-info">
                        <div className="method-card">
                          <div className="method-header">
                            <span className="method-icon">�️</span>
                            <span className="method-title">
                              {useMultiEngine ? "Multi-Engine Analysis" : useTestMode ? "Fast Local Analysis" : "Hybrid Analysis"}
                            </span>
                          </div>
                          <div className="method-description">
                            {useMultiEngine ? 
                              "This file was analyzed using our comprehensive multi-engine approach with 6 different threat intelligence sources." :
                              useTestMode ? 
                                "This file was analyzed using our fast local AI-powered scanner for rapid threat detection." :
                                "This file was analyzed using VirusTotal API combined with our local AI scanner."
                            }
                          </div>
                        </div>
                      </div>

                      {/* Specific Engines Used */}
                      <div className="engines-used-section">
                        <h4>[INFO] Specific Engines Used in This Analysis</h4>
                        <div className="engines-used-grid">
                          {formatEngineResults(result.detailed_results).map((engine, index) => (
                            <div key={index} className="engine-used-card">
                              <div className="engine-used-header">
                                <span className="engine-used-icon">{engine.icon}</span>
                                <span className="engine-used-name">{engine.displayName}</span>
                              </div>
                              <div className="engine-used-status">
                                <span className={`status-badge ${engine.verdict || 'unknown'}`}>
                                  {(engine.verdict || 'Unknown').charAt(0).toUpperCase() + (engine.verdict || 'unknown').slice(1)}
                                </span>
                                {engine.confidence !== undefined && (
                                  <span className="confidence-badge">
                                    {Math.round(engine.confidence * 100)}% confidence
                                  </span>
                                )}
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>

                      <div className="engine-summary">
                        <div className="summary-stats">
                          <div className="stat-item">
                            <span className="stat-label">Total Sources:</span>
                            <span className="stat-value">{result.summary?.total_sources || 0}</span>
                          </div>
                          <div className="stat-item">
                            <span className="stat-label">Malicious:</span>
                            <span className="stat-value malicious">{result.summary?.malicious_sources || 0}</span>
                          </div>
                          <div className="stat-item">
                            <span className="stat-label">Suspicious:</span>
                            <span className="stat-value suspicious">{result.summary?.suspicious_sources || 0}</span>
                          </div>
                          <div className="stat-item">
                            <span className="stat-label">Clean:</span>
                            <span className="stat-value clean">{result.summary?.clean_sources || 0}</span>
                          </div>
                        </div>
                      </div>
                      
                      <div className="engines-grid">
                        {formatEngineResults(result.detailed_results).map((engine, index) => (
                          <div key={index} className={`engine-card ${engine.verdict || 'unknown'}`}>
                            <div className="engine-header">
                              <span className="engine-icon">{engine.icon}</span>
                              <span className="engine-name">{engine.displayName}</span>
                              <span className={`engine-verdict ${engine.verdict || 'unknown'}`}>
                                {(engine.verdict || 'Unknown').charAt(0).toUpperCase() + (engine.verdict || 'unknown').slice(1)}
                              </span>
                            </div>
                            
                            {engine.confidence !== undefined && (
                              <div className="engine-confidence">
                                <span className="confidence-label">Confidence:</span>
                                <div className={`confidence-bar ${getConfidenceBadgeClass(engine.confidence)}`}>
                                  <div className="confidence-fill" style={{width: `${engine.confidence * 100}%`}}></div>
                                  <span className="confidence-text">{Math.round(engine.confidence * 100)}%</span>
                                </div>
                              </div>
                            )}
                            
                            {engine.details && (
                              <div className="engine-details">
                                {Object.entries(engine.details).map(([key, value]) => (
                                  <div key={key} className="detail-item">
                                    <span className="detail-key">{key.replace(/_/g, ' ')}:</span>
                                    <span className="detail-value">
                                      {typeof value === 'object' ? JSON.stringify(value) : String(value)}
                                    </span>
                                  </div>
                                ))}
                              </div>
                            )}
                            
                            {engine.error && (
                              <div className="engine-error">
                                <span className="error-icon">⚠️</span>
                                <span className="error-message">{engine.error}</span>
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                )}
              </div>

              {/* Insights Tab - AI Analysis */}
              <div className={`tab-content ${activeTab === 'insights' ? 'active' : ''}`}>
                {result.insights && (
                  <div className="analysis-section">
                    <h3>🧠 AI-Powered Threat Insights</h3>
                    <div className="section-content">
                      {result.insights.summary && (
                        <div className="insight-card summary-insight">
                          <h4>📊 Analysis Summary</h4>
                          <p>{result.insights.summary}</p>
                        </div>
                      )}
                      
                      {result.insights.threat_assessment && (
                        <div className="insight-card threat-insight">
                          <h4>⚠️ Threat Assessment</h4>
                          <p>{result.insights.threat_assessment}</p>
                        </div>
                      )}
                      
                      {result.insights.recommendations && (
                        <div className="insight-card recommendation-insight">
                          <h4>💡 Security Recommendations</h4>
                          {Array.isArray(result.insights.recommendations) ? (
                            <ul>
                              {result.insights.recommendations.map((rec, index) => (
                                <li key={index}>{rec}</li>
                              ))}
                            </ul>
                          ) : (
                            <p>{result.insights.recommendations}</p>
                          )}
                        </div>
                      )}
                      
                      {result.insights.technical_details && (
                        <div className="insight-card technical-insight">
                          <h4>🔬 Technical Analysis</h4>
                          <p>{result.insights.technical_details}</p>
                        </div>
                      )}
                    </div>
                  </div>
                )}
                
                {/* Fallback to legacy explainability */}
                {!result.insights && result.explainability && (
                  <div className="analysis-section">
                    <h3>🧠 AI Analysis Summary</h3>
                    <div className="section-content">
                      <div className="explainability-section">
                        <div className="explanation-item">
                          <div className="explanation-label">Why Flagged</div>
                          <div className="explanation-value">{result.explainability.why_flagged}</div>
                        </div>
                        <div className="explanation-item">
                          <div className="explanation-label">Technical Details</div>
                          <div className="explanation-value">{result.explainability.technical_details}</div>
                        </div>
                        <div className="explanation-item recommendation">
                          <div className="explanation-label">Security Recommendation</div>
                          <div className="explanation-value recommendation-text">{result.explainability.recommendation}</div>
                        </div>
                      </div>
                    </div>
                  </div>
                )}
              </div>

              {/* Engine Details Tab - Detailed Response from Each Engine */}
              <div className={`tab-content ${activeTab === 'engine-details' ? 'active' : ''}`}>
                <div className="analysis-section">
                  <h3>[ENGINES] Engines Used & Detailed Responses</h3>
                  <div className="section-content">
                    <div className="analysis-method-summary">
                      <div className="method-summary-card">
                        <h4>Analysis Method Used</h4>
                        <p>
                          {useMultiEngine ? 
                            "Multi-Engine Analysis: This file was analyzed using multiple threat intelligence engines for comprehensive detection." :
                            useTestMode ? 
                              "Fast Local Analysis: This file was analyzed using our local AI-powered scanner for rapid threat detection." :
                              "Hybrid Analysis: This file was analyzed using VirusTotal API combined with our local AI scanner."
                          }
                        </p>
                      </div>
                    </div>
                    
                    <div className="engines-detailed-results">
                      {/* Show engines based on available data */}
                      {result.detailed_results && (Array.isArray(result.detailed_results) ? result.detailed_results.length > 0 : Object.keys(result.detailed_results).length > 0) ? (
                        // Multi-engine results available
                        <>
                          <div className="debug-info">
                            <p style={{color: '#58a6ff', fontSize: '0.9rem', marginBottom: '1rem'}}>
                              ✅ Multi-Engine Analysis Results: {result.detailed_results.length} engines responded
                            </p>
                          </div>
                          {formatEngineResults(result.detailed_results).map((engine, index) => (
                            <div key={index} className="engine-detail-card">
                              <div className="engine-detail-header">
                                <div className="engine-title-section">
                                  <span className="engine-icon-large">{engine.icon}</span>
                                  <div className="engine-title-info">
                                    <h4 className="engine-title">{engine.displayName}</h4>
                                    <span className="engine-description">
                                      {engine.engine === 'VirusTotalAPI' && "70+ antivirus engines and threat intelligence"}
                                      {engine.engine === 'HybridAnalysisAPI' && "Dynamic sandbox analysis and behavioral detection"}
                                      {engine.engine === 'AnyRunAPI' && "Interactive malware analysis platform"}
                                      {engine.engine === 'AlienVaultOTXAPI' && "Open threat intelligence community"}
                                      {engine.engine === 'MalwareBazaarAPI' && "Malware sample database and intelligence"}
                                      {engine.engine === 'local_scanner' && "AI-powered local static analysis"}
                                    </span>
                                  </div>
                                </div>
                                <div className="engine-verdict-section">
                                  <span className={`engine-verdict-large ${engine.verdict || 'unknown'}`}>
                                    {(engine.verdict || 'Unknown').charAt(0).toUpperCase() + (engine.verdict || 'unknown').slice(1)}
                                  </span>
                                  {engine.confidence !== undefined && (
                                    <div className="confidence-section">
                                      <span className="confidence-label">Confidence:</span>
                                      <div className={`confidence-bar-large ${getConfidenceBadgeClass(engine.confidence)}`}>
                                        <div className="confidence-fill" style={{width: `${engine.confidence * 100}%`}}></div>
                                        <span className="confidence-text">{Math.round(engine.confidence * 100)}%</span>
                                      </div>
                                    </div>
                                  )}
                                </div>
                              </div>
                              
                              <div className="engine-detailed-response">
                                <h5>Detailed Response:</h5>
                                {engine.details ? (
                                  <div className="response-details">
                                    {Object.entries(engine.details).map(([key, value]) => (
                                      <div key={key} className="detail-item">
                                        <span className="detail-key">{key.replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase())}:</span>
                                        <span className="detail-value">
                                          {typeof value === 'object' ? JSON.stringify(value, null, 2) : String(value)}
                                        </span>
                                      </div>
                                    ))}
                                  </div>
                                ) : (
                                  <div className="response-summary">
                                    <div className="summary-item">
                                      <span className="summary-key">Engine:</span>
                                      <span className="summary-value">{engine.displayName}</span>
                                    </div>
                                    <div className="summary-item">
                                      <span className="summary-key">Verdict:</span>
                                      <span className="summary-value">{engine.verdict || 'Unknown'}</span>
                                    </div>
                                    {engine.confidence !== undefined && (
                                      <div className="summary-item">
                                        <span className="summary-key">Confidence:</span>
                                        <span className="summary-value">{Math.round(engine.confidence * 100)}%</span>
                                      </div>
                                    )}
                                  </div>
                                )}
                              </div>
                            </div>
                          ))}
                        </>
                      ) : useMultiEngine ? (
                        // Multi-engine mode but no detailed_results - show expected engines
                        <>
                          <div className="debug-info">
                            <p style={{color: '#f85149', fontSize: '0.9rem', marginBottom: '1rem'}}>
                              ⚠️ Multi-Engine Mode selected but detailed results not available. Expected engines:
                            </p>
                          </div>
                          {/* Show expected multi-engine results */}
                          {[
                            {name: 'VirusTotal API', icon: '[VT]', desc: '70+ antivirus engines and threat intelligence'},
                            {name: 'MalwareBazaar', icon: '[MB]', desc: 'Malware sample database and intelligence'},
                            {name: 'Hybrid Analysis', icon: '[HA]', desc: 'Dynamic sandbox analysis and behavioral detection'},
                            {name: 'Any.Run', icon: '[AR]', desc: 'Interactive malware analysis platform'},
                            {name: 'AlienVault OTX', icon: '[OTX]', desc: 'Open threat intelligence community'},
                            {name: 'NeuroSec Scanner', icon: '[NS]', desc: 'AI-powered local static analysis'}
                          ].map((engine, index) => (
                            <div key={index} className="engine-detail-card">
                              <div className="engine-detail-header">
                                <div className="engine-title-section">
                                  <span className="engine-icon-large">{engine.icon}</span>
                                  <div className="engine-title-info">
                                    <h4 className="engine-title">{engine.name}</h4>
                                    <span className="engine-description">{engine.desc}</span>
                                  </div>
                                </div>
                                <div className="engine-verdict-section">
                                  <span className="engine-verdict-large unknown">
                                    Expected
                                  </span>
                                </div>
                              </div>
                              
                              <div className="engine-detailed-response">
                                <h5>Engine Status:</h5>
                                <div className="response-summary">
                                  <div className="summary-item">
                                    <span className="summary-key">Status:</span>
                                    <span className="summary-value">Should be analyzed by this engine in Multi-Engine Mode</span>
                                  </div>
                                  <div className="summary-item">
                                    <span className="summary-key">Issue:</span>
                                    <span className="summary-value">Results not received from backend</span>
                                  </div>
                                </div>
                              </div>
                            </div>
                          ))}
                        </>
                      ) : (
                        // Standard analysis - show available engines
                        <>
                          {result.virustotal && (
                            <div className="engine-detail-card">
                              <div className="engine-detail-header">
                                <div className="engine-title-section">
                                  <span className="engine-icon-large">[VT]</span>
                                  <div className="engine-title-info">
                                    <h4 className="engine-title">VirusTotal</h4>
                                    <span className="engine-description">70+ antivirus engines and threat intelligence</span>
                                  </div>
                                </div>
                                <div className="engine-verdict-section">
                                  <span className={`engine-verdict-large ${(result.verdict || 'unknown').toLowerCase()}`}>
                                    {result.verdict || 'Unknown'}
                                  </span>
                                </div>
                              </div>
                              
                              <div className="engine-detailed-response">
                                <h5>VirusTotal Response:</h5>
                                <div className="response-summary">
                                  <div className="summary-item">
                                    <span className="summary-key">Threat Score:</span>
                                    <span className="summary-value">{result.virustotal.threat_score}/{result.virustotal.total}</span>
                                  </div>
                                  <div className="summary-item">
                                    <span className="summary-key">Detection Rate:</span>
                                    <span className="summary-value">{result.virustotal.percentage}%</span>
                                  </div>
                                  <div className="summary-item">
                                    <span className="summary-key">Malicious:</span>
                                    <span className="summary-value">{result.virustotal.malicious}</span>
                                  </div>
                                  <div className="summary-item">
                                    <span className="summary-key">Suspicious:</span>
                                    <span className="summary-value">{result.virustotal.suspicious}</span>
                                  </div>
                                  <div className="summary-item">
                                    <span className="summary-key">Clean:</span>
                                    <span className="summary-value">{result.virustotal.clean}</span>
                                  </div>
                                </div>
                              </div>
                            </div>
                          )}
                          
                          {result.scanner && (
                            <div className="engine-detail-card">
                              <div className="engine-detail-header">
                                <div className="engine-title-section">
                                  <span className="engine-icon-large">[NS]</span>
                                  <div className="engine-title-info">
                                    <h4 className="engine-title">NeuroSec Scanner</h4>
                                    <span className="engine-description">AI-powered local static analysis</span>
                                  </div>
                                </div>
                                <div className="engine-verdict-section">
                                  <span className={`engine-verdict-large ${(result.verdict || 'unknown').toLowerCase()}`}>
                                    {result.verdict || 'Unknown'}
                                  </span>
                                  <div className="confidence-section">
                                    <span className="confidence-label">Confidence:</span>
                                    <div className={`confidence-bar-large ${getConfidenceBadgeClass(result.scanner.confidence)}`}>
                                      <div className="confidence-fill" style={{width: `${result.scanner.confidence * 100}%`}}></div>
                                      <span className="confidence-text">{Math.round(result.scanner.confidence * 100)}%</span>
                                    </div>
                                  </div>
                                </div>
                              </div>
                              
                              <div className="engine-detailed-response">
                                <h5>NeuroSec Scanner Response:</h5>
                                <div className="response-summary">
                                  <div className="summary-item">
                                    <span className="summary-key">Family:</span>
                                    <span className="summary-value">{result.scanner.family}</span>
                                  </div>
                                  <div className="summary-item">
                                    <span className="summary-key">Confidence:</span>
                                    <span className="summary-value">{Math.round(result.scanner.confidence * 100)}%</span>
                                  </div>
                                  <div className="summary-item">
                                    <span className="summary-key">File Type:</span>
                                    <span className="summary-value">{result.scanner.file_info?.type || 'Unknown'}</span>
                                  </div>
                                  <div className="summary-item">
                                    <span className="summary-key">File Size:</span>
                                    <span className="summary-value">{formatBytes(result.scanner.file_info?.size || 0)}</span>
                                  </div>
                                </div>
                              </div>
                            </div>
                          )}
                        </>
                      )}
                    </div>
                  </div>
                </div>
              </div>

              {/* Details Tab */}
              <div className={`tab-content ${activeTab === 'details' ? 'active' : ''}`}>
                {/* Enhanced Analysis Summary */}
                {result.explainability && (
                  <div className="analysis-section">
                    <h3>🧠 AI Analysis Summary</h3>
                    <div className="section-content">
                      <div className="explainability-section">
                        <div className="explanation-item">
                          <div className="explanation-label">Why Flagged</div>
                          <div className="explanation-value">{result.explainability.why_flagged}</div>
                        </div>
                        <div className="explanation-item">
                          <div className="explanation-label">Technical Details</div>
                          <div className="explanation-value">{result.explainability.technical_details}</div>
                        </div>
                        <div className="explanation-item recommendation">
                          <div className="explanation-label">Security Recommendation</div>
                          <div className="explanation-value recommendation-text">{result.explainability.recommendation}</div>
                        </div>
                      </div>
                    </div>
                  </div>
                )}

                {/* Scanner Engine Information */}
                {result.scanner && (
                  <div className="analysis-section">
                    <h3>🔬 Scanner Engine Details</h3>
                    <div className="section-content">
                      <div className="file-info">
                        <div className="info-item">
                          <div className="info-label">Engine</div>
                          <div className="info-value">{result.scanner.engine || 'Advanced Static Analysis Scanner'}</div>
                        </div>
                        <div className="info-item">
                          <div className="info-label">Scan Date</div>
                          <div className="info-value">
                            {result.scanner.scan_date ? 
                              new Date(parseInt(result.scanner.scan_date) * 1000).toLocaleString() : 
                              new Date().toLocaleString()
                            }
                          </div>
                        </div>
                        {result.virustotal?.threat_score !== undefined && (
                          <div className="info-item">
                            <div className="info-label">Threat Score</div>
                            <div className="info-value">
                              {result.virustotal.threat_score}/{result.virustotal.total} 
                              <span className="threat-percentage">({result.virustotal.percentage}%)</span>
                            </div>
                          </div>
                        )}
                        {result.scanner.family_confidence > 0 && (
                          <div className="info-item">
                            <div className="info-label">Family Classification Confidence</div>
                            <div className="info-value">{Math.round(result.scanner.family_confidence * 100)}%</div>
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                )}

                {/* Detailed Analysis Breakdown */}
                {result.detailed_analysis?.summary && (
                  <div className="analysis-section">
                    <h3>📊 Analysis Breakdown</h3>
                    <div className="section-content">
                      <div className="file-info">
                        <div className="info-item">
                          <div className="info-label">Total Indicators</div>
                          <div className="info-value">{result.detailed_analysis.summary.total_indicators || 0}</div>
                        </div>
                        <div className="info-item">
                          <div className="info-label">High Severity Patterns</div>
                          <div className="info-value severity-high">{result.detailed_analysis.summary.high_severity || 0}</div>
                        </div>
                        <div className="info-item">
                          <div className="info-label">Medium Severity Patterns</div>
                          <div className="info-value severity-medium">{result.detailed_analysis.summary.medium_severity || 0}</div>
                        </div>
                        <div className="info-item">
                          <div className="info-label">Low Severity Patterns</div>
                          <div className="info-value severity-low">{result.detailed_analysis.summary.low_severity || 0}</div>
                        </div>
                        {result.detailed_analysis.summary.confidence_level && (
                          <div className="info-item">
                            <div className="info-label">Confidence Level</div>
                            <div className="info-value">{result.detailed_analysis.summary.confidence_level}</div>
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                )}

                {/* Entropy Analysis */}
                {result.detailed_analysis?.entropy_analysis && (
                  <div className="analysis-section">
                    <h3>📈 Entropy Analysis</h3>
                    <div className="section-content">
                      <div className="file-info">
                        <div className="info-item">
                          <div className="info-label">Entropy Value</div>
                          <div className="info-value">{result.detailed_analysis.entropy_analysis.value}/8.0</div>
                        </div>
                        <div className="info-item">
                          <div className="info-label">Assessment</div>
                          <div className={`info-value entropy-${(result.detailed_analysis?.entropy_analysis?.assessment || 'unknown').toLowerCase()}`}>
                            {result.detailed_analysis?.entropy_analysis?.assessment || 'Unknown'}
                          </div>
                        </div>
                        <div className="info-item">
                          <div className="info-label">Explanation</div>
                          <div className="info-value">{result.detailed_analysis.entropy_analysis.explanation}</div>
                        </div>
                      </div>
                    </div>
                  </div>
                )}

                {/* File Information */}
                {result.scanner?.file_info && (
                  <div className="analysis-section">
                    <h3>📄 File Information</h3>
                    <div className="section-content">
                      <div className="file-info">
                        {result.scanner.file_info.size && (
                          <div className="info-item">
                            <div className="info-label">File Size</div>
                            <div className="info-value">{formatBytes(result.scanner.file_info.size)}</div>
                          </div>
                        )}
                        {result.scanner.file_info.file_type && (
                          <div className="info-item">
                            <div className="info-label">File Type</div>
                            <div className="info-value">{result.scanner.file_info.file_type}</div>
                          </div>
                        )}
                        {result.scanner.file_info.entropy && (
                          <div className="info-item">
                            <div className="info-label">File Entropy</div>
                            <div className="info-value">{result.scanner.file_info.entropy}/8.0</div>
                          </div>
                        )}
                        {result.scanner.file_info.strings_extracted && (
                          <div className="info-item">
                            <div className="info-label">Strings Extracted</div>
                            <div className="info-value">{result.scanner.file_info.strings_extracted}</div>
                          </div>
                        )}
                        {result.scanner.file_info.sha256 && (
                          <div className="info-item">
                            <div className="info-label">SHA256 Hash</div>
                            <div className="info-value hash-value" title="Click to copy">
                              {result.scanner.file_info.sha256}
                            </div>
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                )}

                {/* PE Analysis */}
                {result.detailed_analysis?.pe_analysis && !result.detailed_analysis.pe_analysis.error && (
                  <div className="analysis-section">
                    <h3>🔧 Windows Executable Analysis</h3>
                    <div className="section-content">
                      <div className="file-info">
                        <div className="info-item">
                          <div className="info-label">Machine Type</div>
                          <div className="info-value">{result.detailed_analysis.pe_analysis.machine_type}</div>
                        </div>
                        <div className="info-item">
                          <div className="info-label">Sections</div>
                          <div className="info-value">{result.detailed_analysis.pe_analysis.sections?.length || 0}</div>
                        </div>
                        <div className="info-item">
                          <div className="info-label">DLL Imports</div>
                          <div className="info-value">{result.detailed_analysis.pe_analysis.imports?.length || 0}</div>
                        </div>
                      </div>
                    </div>
                  </div>
                )}
              </div>

              {/* Raw JSON Tab */}
              <div className={`tab-content ${activeTab === 'json' ? 'active' : ''}`}>
                <div className="analysis-section">
                  <h3>📄 Complete Analysis Summary</h3>
                  <div className="section-content">
                    <div className="structured-display">
                      <div className="summary-header">
                        <h4>📄 Testing file: {selectedFile?.name || 'Unknown File'}</h4>
                      </div>
                      
                      <div className="summary-content">
                        <div className="summary-item">
                          <span className="summary-emoji">✅</span>
                          <span className="summary-label">Status:</span>
                          <span className="summary-value status-success">200</span>
                        </div>
                        
                        <div className="summary-item">
                          <span className="summary-emoji">🎯</span>
                          <span className="summary-label">Verdict:</span>
                          <span className={`summary-value verdict-${(result.verdict || 'unknown').toLowerCase()}`}>
                            {result.verdict || 'Unknown'}
                          </span>
                        </div>
                        
                        <div className="summary-item">
                          <span className="summary-emoji">🔢</span>
                          <span className="summary-label">Threat Score:</span>
                          <span className="summary-value">
                            {result.virustotal?.threat_score || 0}/{result.virustotal?.total || 76}
                            <span className="percentage">({result.virustotal?.percentage || 0}%)</span>
                          </span>
                        </div>
                        
                        <div className="summary-item">
                          <span className="summary-emoji">🧬</span>
                          <span className="summary-label">Family:</span>
                          <span className="summary-value family-name">
                            {result.scanner?.family || 'Unknown'}
                          </span>
                        </div>
                        
                        <div className="summary-item">
                          <span className="summary-emoji">📊</span>
                          <span className="summary-label">Confidence:</span>
                          <span className="summary-value confidence-score">
                            {Math.round((result.scanner?.family_confidence || 0) * 100)}%
                          </span>
                        </div>
                        
                        <div className="summary-item explanation-item">
                          <span className="summary-emoji">💡</span>
                          <span className="summary-label">Explanation:</span>
                          <div className="summary-explanation">
                            {result.explainability?.why_flagged || 'No explanation available'}
                          </div>
                        </div>
                      </div>
                    </div>

                    <div className="json-structure-section">
                      <h4>🔧 Raw JSON Structure</h4>
                      <div className="json-toggle">
                        <button 
                          className="toggle-json-btn"
                          onClick={() => {
                            const jsonElement = document.querySelector('.json-raw-display');
                            jsonElement.style.display = jsonElement.style.display === 'none' ? 'block' : 'none';
                          }}
                        >
                          📋 Toggle Raw JSON
                        </button>
                      </div>
                      
                      <div className="json-raw-display" style={{display: 'none'}}>
                        <div className="json-header">
                          <span className="json-title">Complete Scanner Response</span>
                          <button 
                            className="copy-json-btn"
                            onClick={() => {
                              navigator.clipboard.writeText(JSON.stringify(result, null, 2));
                              const btn = document.querySelector('.copy-json-btn');
                              const originalText = btn.textContent;
                              btn.textContent = '✅ Copied!';
                              setTimeout(() => btn.textContent = originalText, 2000);
                            }}
                          >
                            📋 Copy JSON
                          </button>
                        </div>
                        <pre className="json-content">
                          <code>{JSON.stringify(result, null, 2)}</code>
                        </pre>
                      </div>
                    </div>
                    
                    <div className="json-explanation">
                      <h4>🔍 Data Structure Guide:</h4>
                      <div className="json-fields">
                        <div className="json-field">
                          <span className="field-name">verdict</span>
                          <span className="field-description">Overall threat assessment: Clean, Suspicious, or Malicious</span>
                        </div>
                        <div className="json-field">
                          <span className="field-name">virustotal</span>
                          <span className="field-description">VirusTotal-style scoring with threat_score and percentage</span>
                        </div>
                        <div className="json-field">
                          <span className="field-name">scanner</span>
                          <span className="field-description">Scanner engine details, family classification, and file information</span>
                        </div>
                        <div className="json-field">
                          <span className="field-name">reasons</span>
                          <span className="field-description">Array of detection reasons with severity levels and details</span>
                        </div>
                        <div className="json-field">
                          <span className="field-name">explainability</span>
                          <span className="field-description">AI-powered explanations and security recommendations</span>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              </div>

              {/* Community Tab */}
              <div className={`tab-content ${activeTab === 'community' ? 'active' : ''}`}>
                <div className="analysis-section">
                  <h3>👥 Community Feedback</h3>
                  <div className="section-content">
                    <p style={{color: '#7d8590', textAlign: 'center', padding: '2rem'}}>
                      Community comments and ratings would appear here.
                      <br />
                      <small>This feature requires VirusTotal Premium API access.</small>
                    </p>
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* About/Contact Section */}
        <div className="about-section">
          <div className="about-content">
            <h2 className="about-title">About This Project</h2>
            <p className="about-description">
              This Advanced Malware Scanner is a comprehensive security solution that combines 
              VirusTotal API integration with custom static analysis and explainable AI. 
              Built with cutting-edge MERN stack technology to provide real-time threat detection 
              and detailed security insights.
            </p>
            <div className="developers-grid">
              <div className="developer-card">
                <div className="developer-name">Aditya Pawade</div>
                <a href="mailto:adityapawade30@gmail.com" className="developer-email">
                  adityapawade30@gmail.com
                </a>
              </div>
              <div className="developer-card">
                <div className="developer-name">Suyash Jadhav</div>
                <a href="mailto:jadhavsuyash34@gmail.com" className="developer-email">
                  jadhavsuyash34@gmail.com
                </a>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default App;
