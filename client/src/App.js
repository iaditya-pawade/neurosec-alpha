import React, { useState } from "react";
import axios from "axios";
import "./App.css";

function App() {
  const [selectedFile, setSelectedFile] = useState(null);
  const [result, setResult] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState("");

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

    const formData = new FormData();
    formData.append("file", selectedFile);

    setIsLoading(true);
    setError("");

    try {
      // Our backend is running on port 5001
      const response = await axios.post(
        "http://localhost:5001/api/upload",
        formData,
        {
          headers: {
            "Content-Type": "multipart/form-data",
          },
        }
      );
      setResult(response.data);
    } catch (err) {
      setError(err.response?.data?.error || "An unexpected error occurred.");
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="container">
      <h1>Malware Scanner</h1>
      <p>Upload a file to check if it's malicious using the VirusTotal API.</p>

      <input type="file" onChange={handleFileChange} />
      <button onClick={handleUpload} disabled={isLoading}>
        {isLoading ? "Analyzing..." : "Analyze File"}
      </button>

      {isLoading && <div className="loader"></div>}

      {error && <div className="result-box error-box">{error}</div>}

      {result && (
        <div className={`result-box ${result.verdict.toLowerCase()}`}>
          <h2>Analysis Result</h2>
          <p>
            <strong>Verdict: </strong>
            <span>{result.verdict}</span>
          </p>
          <p>
            <small>
              {result.malicious} out of {result.total} engines flagged this as
              malicious.
            </small>
          </p>
        </div>
      )}
    </div>
  );
}

export default App;
