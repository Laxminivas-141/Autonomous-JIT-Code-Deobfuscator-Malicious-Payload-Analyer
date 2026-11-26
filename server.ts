import 'dotenv/config';
import express from 'express';
import path from 'path';
import fs from 'fs';
import { createServer as createViteServer } from 'vite';
import { GoogleGenAI } from '@google/genai';

async function startServer() {
  const app = express();
  const PORT = 3000;
  
  app.use(express.json());

  // API Routes
  app.post('/api/analyze', async (req, res) => {
    try {
      const { fileName, signature, behavior } = req.body;
      const apiKey = process.env.GEMINI_API_KEY;
      
      if (!apiKey) {
        return res.status(500).json({ error: 'GEMINI_API_KEY is missing' });
      }

      const ai = new GoogleGenAI({ 
        apiKey,
        httpOptions: {
          headers: {
            'User-Agent': 'aistudio-build',
          }
        }
      });

      const prompt = `Act as an expert cybersecurity AI agent analyzing a suspected malware payload. 
      File Name: ${fileName}
      Behavior signature: ${signature}
      Intercepted activities: ${behavior}
      
      Please classify this payload. Provide a JSON response with the following keys:
      - riskScore: A number between 1 and 100 representing the threat level.
      - classification: A short name for the malware family or type (e.g., "Ryuk Ransomware", "Cobalt Strike", "Keylogger").
      - confidence: A percentage string (e.g., "98.4%").
      - recommendedAction: A short action (e.g., "QUARANTINED", "BLOCKED IP").
      - description: A 1-2 sentence technical analysis.`;

      const response = await ai.models.generateContent({
        model: 'gemini-3.5-flash',
        contents: prompt,
        config: {
          responseMimeType: 'application/json',
        }
      });

      const data = JSON.parse(response.text || '{}');
      res.json(data);
    } catch (error) {
      console.error('Error analyzing payload:', error);
      res.status(500).json({ error: 'Failed to analyze payload' });
    }
  });

  app.post('/api/scan-local-system', async (req, res) => {
    try {
      const scanDir = process.platform === 'win32' 
        ? 'C:\\Windows\\System32' 
        : '/bin';
        
      const allFiles = fs.readdirSync(scanDir).filter(f => f.endsWith('.dll') || f.endsWith('.exe') || f.endsWith('.so'));
      // Pick 1 random file to simulate a fast local scan
      const shuffled = allFiles.sort(() => 0.5 - Math.random());
      const files = shuffled.slice(0, 1);
      
      const results = [];
      for (const file of files) {
        const filePath = path.join(scanDir, file);
        try {
          const stats = fs.statSync(filePath);
          if (stats.isFile()) {
            const buffer = Buffer.alloc(1024);
            const fd = fs.openSync(filePath, 'r');
            const bytesRead = fs.readSync(fd, buffer, 0, 1024, 0);
            fs.closeSync(fd);
            
            const b64 = buffer.subarray(0, bytesRead).toString('base64');
            
            const response = await fetch('http://localhost:8080/api/v1/submit', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                filename: file,
                content_b64: b64,
                source_ip: '127.0.0.1',
                submitted_by: 'agentic-ui-local-scan'
              })
            });
            results.push({ file, success: response.ok });
          }
        } catch (fileErr) {
           console.warn('Could not read file:', file, fileErr);
        }
      }
      res.json({ success: true, scanned: files.length, results });
    } catch (error) {
      console.error('Scan error:', error);
      res.status(500).json({ error: 'Failed to perform local scan' });
    }
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
