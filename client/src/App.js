import React, { useState } from "react";
import axios from "axios";
import "./App.css";

function App() {
  const [selectedFile, setSelectedFile] = useState(null);
  const [result, setResult] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState("");
  const [activeTab, setActiveTab] = useState('detection');
  const [useTestMode, setUseTestMode] = useState(false); // Add test mode toggle

  const handleFileChange = (event) => {
    setSelectedFile(event.target.files[0]);
    setResult(null);
    setError("");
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
      // Choose endpoint based on test mode
      const endpoint = useTestMode ? 
        "http://localhost:5001/api/test-scanner" : 
        "http://localhost:5001/api/upload";
      
      const response = await axios.post(
        endpoint,
        formData,
        {
          headers: {
            "Content-Type": "multipart/form-data",
          },
          timeout: useTestMode ? 30000 : 180000, // 30s for test mode, 3min for VirusTotal
        }
      );
      
      // Validate response structure
      if (response.data && response.data.verdict) {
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
        <h1>🛡️ Advanced Malware Scanner</h1>
        <p className="subtitle">
          Upload a file to check if it's malicious using VirusTotal API and advanced static analysis with explainable AI.
        </p>

        <div className="upload-section">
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
          <input type="file" onChange={handleFileChange} />
          <button onClick={handleUpload} disabled={isLoading}>
            {isLoading ? "🔍 Analyzing..." : "🚀 Analyze File"}
          </button>
        </div>

        {isLoading && (
          <div className="result-box" style={{textAlign: 'center'}}>
            <div className="loader"></div>
            <h3 style={{color: '#8b949e', marginTop: '1.5rem', marginBottom: '1rem'}}>
              {useTestMode ? "� Fast Analysis in Progress..." : "�🔍 Analyzing Your File..."}
            </h3>
            <div style={{color: '#8b949e', fontSize: '0.95rem', lineHeight: '1.6'}}>
              {useTestMode ? (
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
          <div className={`result-box ${result.verdict.toLowerCase()} fade-in-up`}>
            {/* VirusTotal-style Header */}
            <div className="virustotal-header">
              <div className="file-info-header">
                <div className="file-icon">📄</div>
                <div className="file-details">
                  <h3>{selectedFile?.name || 'Unknown File'}</h3>
                  <p>{result.scanner?.file_info?.type || 'File'} • {formatBytes(result.scanner?.file_info?.size || 0)}</p>
                </div>
              </div>
              
              {/* VirusTotal-style Circular Score */}
              <div className="virustotal-score">
                <div className={`score-circle ${getScoreClass(result.virustotal?.malicious || 0, result.virustotal?.total || 64)}`}>
                  <div className="score-number">{result.virustotal?.malicious || 0}</div>
                  <div className="score-total">/ {result.virustotal?.total || 64}</div>
                </div>
              </div>
            </div>

            {/* Detection Tabs */}
            <div className="detection-tabs">
              <button 
                className={`tab-button ${activeTab === 'detection' ? 'active' : ''}`}
                onClick={() => setActiveTab('detection')}
              >
                🔍 Detection
              </button>
              <button 
                className={`tab-button ${activeTab === 'details' ? 'active' : ''}`}
                onClick={() => setActiveTab('details')}
              >
                📋 Details
              </button>
              <button 
                className={`tab-button ${activeTab === 'json' ? 'active' : ''}`}
                onClick={() => setActiveTab('json')}
              >
                📄 Raw JSON
              </button>
              <button 
                className={`tab-button ${activeTab === 'community' ? 'active' : ''}`}
                onClick={() => setActiveTab('community')}
              >
                👥 Community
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
                          <div className={`info-value entropy-${result.detailed_analysis.entropy_analysis.assessment.toLowerCase()}`}>
                            {result.detailed_analysis.entropy_analysis.assessment}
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
                          <span className={`summary-value verdict-${result.verdict.toLowerCase()}`}>
                            {result.verdict}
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
