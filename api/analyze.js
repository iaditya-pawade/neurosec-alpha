// Simple test API endpoint for Vercel
export default async function handler(req, res) {
  // Set CORS headers
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  if (req.method === 'GET') {
    return res.status(200).json({
      message: "NeuroSec Multi-Engine API is working!",
      status: "operational",
      engines: ["VirusTotal", "AbuseIPDB", "MetaDefender", "URLVoid", "ThreatCrowd", "Static Analysis", "NeuroSec", "MalwareBazaar"],
      timestamp: new Date().toISOString()
    });
  }

  if (req.method === 'POST') {
    // Mock response for now
    return res.status(200).json({
      success: true,
      results: {
        filename: "test-file.exe",
        engines: [
          {
            name: "VirusTotal",
            status: "clean",
            detections: "0/70",
            icon: "🛡️"
          },
          {
            name: "Static Analysis", 
            status: "suspicious",
            threat_score: 65,
            icon: "🔍"
          }
        ]
      }
    });
  }

  return res.status(405).json({ error: 'Method not allowed' });
}