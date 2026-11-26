import React, { useState, useEffect, useRef } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import { 
  Shield, 
  Activity, 
  Terminal, 
  Cpu, 
  Database, 
  LayoutDashboard, 
  Settings, 
  AlertTriangle, 
  Play, 
  Bug, 
  Network,
  Lock,
  ChevronRight,
  FileCode2,
  CheckCircle2,
  Radio,
  RefreshCw,
  Trash2,
  ArrowUp,
  ArrowDown
} from 'lucide-react';

const steps = [
  { 
    id: 1, 
    title: 'Ingestion & Pre-Processing', 
    subtitle: 'The Customs Bouncer',
    desc: 'Go & Kafka intercept and isolate the payload.', 
    icon: Network 
  },
  { 
    id: 2, 
    title: 'JIT Deobfuscation', 
    subtitle: 'Bomb Squad Chamber',
    desc: 'Docker/gVisor sandbox execution & Unicorn hooking.', 
    icon: Cpu 
  },
  { 
    id: 3, 
    title: 'Payload Stripped', 
    subtitle: 'Extraction Phase',
    desc: 'Naked code extracted from memory securely.', 
    icon: FileCode2 
  },
  { 
    id: 4, 
    title: 'AI Classification', 
    subtitle: 'Forensics Lab',
    desc: 'PyTorch ML model & Pinecone Vector matching.', 
    icon: Database 
  },
];

export default function App() {
  const [activeTab, setActiveTab] = useState('Dashboard');
  const [activeStep, setActiveStep] = useState(0);
  const [isSimulating, setIsSimulating] = useState(false);
  const [logs, setLogs] = useState<string[]>([]);
  const logsEndRef = useRef<HTMLDivElement>(null);
  const [autoScanEnabled, setAutoScanEnabled] = useState(false);
  const [timeToNextScan, setTimeToNextScan] = useState(600);
  const [scanTimeLeft, setScanTimeLeft] = useState(300);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [nodesState, setNodesState] = useState(
    [1, 2, 3, 4, 5, 6].map(id => ({
      id,
      status: id % 2 === 0 ? 'idle' : 'active',
      memory: id % 2 === 0 ? Math.floor(Math.random() * 50) + 50 : Math.floor(Math.random() * 1000) + 1500,
      cpu: id % 2 === 0 ? Math.floor(Math.random() * 5) + 1 : Math.floor(Math.random() * 40) + 60,
      hooks: id % 2 === 0 ? 0 : Math.floor(Math.random() * 15) + 2,
      netUp: id % 2 === 0 ? 0 : Math.floor(Math.random() * 100),
      netDown: id % 2 === 0 ? 0 : Math.floor(Math.random() * 100),
    }))
  );

  const handleRestartNode = (id: number) => {
    setNodesState(prev => prev.map(node => 
      node.id === id 
        ? { ...node, status: 'restarting', memory: 0, cpu: 100, hooks: 0, netUp: 0, netDown: 0 }
        : node
    ));
    setTimeout(() => {
      setNodesState(prev => prev.map(node => 
        node.id === id 
          ? { ...node, status: 'idle', memory: Math.floor(Math.random() * 50) + 50, cpu: Math.floor(Math.random() * 5) + 1, hooks: 0, netUp: 0, netDown: 0 }
          : node
      ));
    }, 2000);
  };

  const handleKillNode = (id: number) => {
    setNodesState(prev => prev.map(node => 
      node.id === id 
        ? { ...node, status: 'killed', memory: 0, cpu: 0, hooks: 0, netUp: 0, netDown: 0 }
        : node
    ));
  };

  const [aiResult, setAiResult] = useState<{ riskScore: number, classification: string, confidence: string, recommendedAction: string, description: string } | null>(null);

  // Auto-scroll logs
  useEffect(() => {
    logsEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [logs]);

  // WebSocket Connection
  useEffect(() => {
    const ws = new WebSocket('ws://localhost:8080/ws/stream');
    
    ws.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);
        const addLog = (msg: string) => setLogs(prev => [...prev, `[${new Date().toISOString().split('T')[1].slice(0, -1)}] ${msg}`]);
        
        switch (data.type) {
          case 'payload_received':
            setActiveStep(1);
            addLog(`[KAFKA] Payload queued: ${data.payload.filename}`);
            break;
          case 'analysis_started':
            if (data.payload.stage === 'JIT_EXTRACTION') {
              setActiveStep(2);
              addLog('[SANDBOX] Transferring to gVisor isolated pod...');
            } else if (data.payload.stage === 'PAYLOAD_STRIPPED') {
              setActiveStep(3);
              addLog('[EXTRACT] Naked binary successfully dumped from memory.');
            } else if (data.payload.stage === 'AI_CLASSIFICATION') {
              setActiveStep(4);
              addLog('[AI_AGENT] Extracting behavioral DNA signature...');
            } else if (data.payload.stage === 'SANDBOX_PROVISIONING') {
              setActiveStep(1);
            }
            break;
          case 'analysis_complete':
            setActiveStep(5);
            setAiResult({
              classification: data.payload.malware_family || data.payload.classification,
              confidence: data.payload.confidence,
              riskScore: data.payload.risk_score,
              recommendedAction: data.payload.recommended_action,
              description: data.payload.deobfuscated_code
            });
            setIsSimulating(false);
            addLog(`[AI_AGENT] Analysis complete: ${data.payload.malware_family} (Risk: ${data.payload.risk_score})`);
            break;
        }
      } catch (err) {
        console.error('WS parse error:', err);
      }
    };
    
    return () => ws.close();
  }, []);

  // Timer Countdown
  useEffect(() => {
    let interval: NodeJS.Timeout;
    if (isSimulating && activeStep > 0 && activeStep < 5) {
      interval = setInterval(() => {
        setScanTimeLeft(prev => prev > 0 ? prev - 1 : 0);
      }, 1000);
    }
    return () => clearInterval(interval);
  }, [isSimulating, activeStep]);

  const runSimulation = async (files?: FileList | null) => {
    if (isSimulating) return;
    const isMultiScan = files && files.length > 1;
    const isTotalScan = !files || files.length === 0;
    
    const fileName = isTotalScan
      ? 'TOTAL_SYSTEM_SCAN.dmp'
      : isMultiScan 
        ? `BATCH SCAN [${files.length} FILES]` 
        : files && files.length === 1 ? files[0].name : 'System_Memory_Segment_0x4F.dmp';

    setIsSimulating(true);
    setActiveStep(1);
    setLogs([]);
    setAiResult(null);
    setTimeToNextScan(600);
    setScanTimeLeft(60); // 1 minute exactly
    
    const addLog = (msg: string) => setLogs(prev => [...prev, `[${new Date().toISOString().split('T')[1].slice(0, -1)}] ${msg}`]);

    addLog('[SYSTEM] Initializing Agentic AI Payload Analyzer...');
    
    try {
      if (isTotalScan) {
        addLog(`[SYSTEM] Initiating full system memory and disk scan...`);
        const response = await fetch('/api/scan-local-system', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
        });
        if (!response.ok) throw new Error('Local Scan API Error');
        addLog(`[SYSTEM] Submitted system artifacts to JIT Analyzer ingestion pipeline.`);
      } else {
        const response = await fetch('http://localhost:8080/api/v1/submit', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            filename: fileName,
            content_b64: "dGVzdCBwYXlsb2FkIG1vY2sgY29udGVudA==", // Mock base64 for single file
            source_ip: "192.168.1.100",
            submitted_by: "agentic-ui"
          })
        });
        if (!response.ok) throw new Error('Ingestion API Error');
        addLog(`[SYSTEM] Submitted payload to JIT Analyzer ingestion pipeline.`);
      }
    } catch (err) {
      addLog('[ERROR] Failed to contact Ingestion API.');
      setIsSimulating(false);
    }
  };

  const runSimulationRef = useRef(runSimulation);
  useEffect(() => {
    runSimulationRef.current = runSimulation;
  }, [runSimulation]);

  useEffect(() => {
    if (!autoScanEnabled) {
      setTimeToNextScan(600);
      return;
    }
    const interval = setInterval(() => {
      setTimeToNextScan((prev) => {
        if (prev <= 1) {
          runSimulationRef.current();
          return 600;
        }
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(interval);
  }, [autoScanEnabled]);

  return (
    <div className="min-h-screen bg-[#050505] text-white font-mono selection:bg-orange-500/30 flex overflow-hidden">
      
      {/* Sidebar - Glassmorphic */}
      <aside className="w-64 border-r border-white/5 bg-gradient-to-b from-white/5 to-black/40 backdrop-blur-2xl shadow-[8px_0_32px_0_rgba(0,0,0,0.5)] flex flex-col z-20 relative">
        <div className="absolute inset-0 bg-gradient-to-b from-orange-500/5 to-transparent opacity-50 pointer-events-none" />
        <div className="absolute inset-y-0 right-0 w-[1px] bg-gradient-to-b from-white/20 to-transparent pointer-events-none" />
        
        <div className="p-6 flex items-center gap-3 border-b border-white/5 relative">
          <div className="absolute bottom-0 inset-x-0 h-[1px] bg-gradient-to-r from-transparent via-white/10 to-transparent pointer-events-none" />
          <div className="relative flex items-center justify-center w-10 h-10 bg-gradient-to-br from-orange-500/20 to-orange-500/5 rounded-xl border border-white/10 border-t-white/20 shadow-[0_4px_12px_rgba(255,87,34,0.3),inset_0_1px_1px_rgba(255,255,255,0.2)]">
            <Shield className="w-5 h-5 text-orange-500 drop-shadow-[0_0_8px_rgba(255,87,34,0.8)]" />
          </div>
          <div>
            <h1 className="font-bold text-sm tracking-wider uppercase text-orange-50 drop-shadow-md">JIT Analyzer</h1>
            <p className="text-[10px] text-orange-500/80 tracking-widest font-bold">CYBER-WARFARE TERMINAL</p>
          </div>
        </div>

        <nav className="flex-1 p-4 space-y-2">
          {[
            { name: 'Dashboard', icon: LayoutDashboard },
            { name: 'Live Intercepts', icon: Activity },
            { name: 'Threat Intel DB', icon: Database },
            { name: 'Terminal Logs', icon: Terminal },
            { name: 'Settings', icon: Settings },
          ].map((item, idx) => {
            const isActive = activeTab === item.name;
            return (
            <button 
              key={idx}
              onClick={() => setActiveTab(item.name)}
              className={`w-full flex items-center gap-3 px-4 py-3 rounded-xl text-sm transition-all duration-300 ${
                isActive 
                  ? 'bg-gradient-to-r from-orange-500/20 to-transparent border border-orange-500/20 border-l-4 border-l-orange-500 text-orange-400 shadow-[inset_0_2px_8px_rgba(0,0,0,0.2)]' 
                  : 'text-gray-400 hover:text-gray-100 hover:bg-white/5 hover:shadow-[inset_0_1px_1px_rgba(255,255,255,0.05)]'
              }`}
            >
              <item.icon className={`w-4 h-4 ${isActive ? 'drop-shadow-[0_0_5px_rgba(255,87,34,0.8)]' : ''}`} />
              {item.name}
            </button>
          )})}
        </nav>
        
        <div className="p-4 border-t border-white/5 relative">
          <div className="absolute top-0 inset-x-0 h-[1px] bg-gradient-to-r from-transparent via-white/10 to-transparent pointer-events-none" />
          <div className="bg-gradient-to-br from-black/40 to-black/80 border border-white/5 border-t-white/10 rounded-xl p-4 flex items-center gap-3 shadow-[inset_0_2px_8px_rgba(0,0,0,0.5)]">
            <div className="w-2 h-2 rounded-full bg-orange-500 animate-pulse shadow-[0_0_8px_rgba(255,87,34,1)] ring-2 ring-orange-500/30" />
            <span className="text-xs text-orange-100/70 font-semibold tracking-wide">System Online (Secure)</span>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 flex flex-col relative bg-[#030303] overflow-hidden z-0">
        {/* Background Decorative Elements */}
        <div className="absolute top-[-20%] right-[-10%] w-[600px] h-[600px] bg-gradient-to-br from-orange-500/10 to-red-600/5 rounded-full blur-[120px] pointer-events-none z-[-1]" />
        <div className="absolute bottom-[-10%] left-[10%] w-[500px] h-[500px] bg-gradient-to-tr from-red-600/10 to-orange-500/10 rounded-full blur-[100px] pointer-events-none z-[-1]" />
        <div className="absolute top-[40%] left-[40%] w-[400px] h-[400px] bg-orange-500/5 rounded-full blur-[120px] pointer-events-none z-[-1]" />

        {/* Topbar */}
        <header className="h-16 border-b border-white/5 flex items-center justify-between px-6 bg-gradient-to-r from-white/5 to-black/40 backdrop-blur-2xl shadow-[0_8px_32px_0_rgba(0,0,0,0.4)] z-20 relative">
          <div className="absolute bottom-0 inset-x-0 h-[1px] bg-gradient-to-r from-transparent via-white/10 to-transparent pointer-events-none" />
          <h2 className="text-xl font-black tracking-tighter uppercase text-orange-50 flex items-center gap-3 drop-shadow-md">
            <div className="p-1.5 bg-orange-500/20 rounded-md border border-orange-500/30 shadow-[inset_0_1px_1px_rgba(255,255,255,0.2)]">
              <Activity className="w-5 h-5 text-orange-500 drop-shadow-[0_0_5px_rgba(255,87,34,0.8)]" />
            </div>
            Active Threat Operations
          </h2>
          <div className="flex gap-6 text-[11px] font-mono tracking-widest uppercase">
            <div className="flex flex-col items-end justify-center">
              <span className="text-orange-500/60 font-bold">Analyzed</span>
              <span className="text-sm font-black text-orange-100 drop-shadow-sm">12,492</span>
            </div>
            <div className="flex flex-col items-end justify-center border-l border-white/10 pl-6 shadow-[-1px_0_0_0_rgba(0,0,0,0.5)]">
              <span className="text-orange-500/60 font-bold">High Risk</span>
              <span className="text-sm font-black text-orange-500 drop-shadow-[0_0_8px_rgba(255,87,34,0.8)]">341</span>
            </div>
          </div>
        </header>

        {/* Dynamic Main Content */}
        {activeTab === 'Dashboard' ? (
        <div className="flex-1 p-6 grid grid-cols-4 gap-4 overflow-y-auto z-10 h-full">
          
          {/* Main Visualizer + Terminal (col-span-3) */}
          <div className="col-span-3 flex flex-col bg-gradient-to-br from-white/10 to-black/40 backdrop-blur-2xl border border-white/10 border-t-white/20 border-l-white/20 rounded-3xl p-6 relative shadow-[0_16px_32px_0_rgba(0,0,0,0.5),inset_0_1px_0_0_rgba(255,255,255,0.2)]">
            <div className="absolute inset-0 bg-[linear-gradient(to_right,#ffffff05_1px,transparent_1px),linear-gradient(to_bottom,#ffffff05_1px,transparent_1px)] bg-[size:4rem_4rem] [mask-image:radial-gradient(ellipse_60%_60%_at_50%_0%,#000_70%,transparent_100%)] rounded-3xl pointer-events-none" />
            <div className="flex items-start justify-between mb-8 relative z-10">
              <div>
                <h3 className="text-xs font-mono uppercase tracking-[0.3em] text-orange-500/80 mb-1 font-bold">Pipeline Visualizer</h3>
                <h2 className="text-3xl font-black text-orange-50 drop-shadow-md">Deobfuscation</h2>
                <p className="text-[11px] text-orange-100/60 mt-2 uppercase tracking-widest font-mono font-bold">Scan local system files through the 4-stage JIT pipeline.</p>
              </div>
              
              <div className="flex flex-col items-end gap-2">
                <button 
                  onClick={() => runSimulation()}
                  disabled={isSimulating}
                  className={`flex items-center gap-2 px-6 py-3 rounded-xl font-bold uppercase tracking-wider text-xs transition-all duration-300 ${
                    isSimulating 
                      ? 'bg-black/40 text-orange-500/50 cursor-not-allowed border border-white/5 shadow-[inset_0_2px_8px_rgba(0,0,0,0.8)]'
                      : 'bg-gradient-to-b from-orange-400 to-orange-600 border border-orange-300 text-black shadow-[0_8px_16px_rgba(255,87,34,0.4),inset_0_1px_2px_rgba(255,255,255,0.8)] hover:shadow-[0_12px_24px_rgba(255,87,34,0.6),inset_0_1px_2px_rgba(255,255,255,0.9)] hover:-translate-y-0.5 active:translate-y-0.5 active:shadow-[inset_0_2px_4px_rgba(0,0,0,0.4)]'
                  }`}
                >
                  {isSimulating ? <Activity className="w-4 h-4 animate-spin text-orange-900" /> : <Play className="w-4 h-4" />}
                  {isSimulating ? 'Processing...' : 'Scan Total System'}
                </button>
                {autoScanEnabled && (
                  <div className="text-[10px] text-orange-500/80 font-mono font-bold tracking-widest uppercase flex items-center gap-1.5">
                    <span className="w-1.5 h-1.5 rounded-full bg-orange-500 animate-pulse"></span>
                    Next scan: {Math.floor(timeToNextScan / 60)}:{(timeToNextScan % 60).toString().padStart(2, '0')}
                  </div>
                )}
              </div>
            </div>

            {/* Pipeline Stepper */}
            <div className="flex justify-between items-center relative px-8 mb-12 flex-1 max-h-[160px]">
               <div className="absolute w-[80%] h-[2px] bg-gradient-to-r from-orange-500/5 via-orange-500 to-orange-500/5 top-7 left-1/2 -translate-x-1/2 -z-10 opacity-20"></div>
               {steps.map((step, idx) => {
                 const isActive = activeStep === step.id;
                 const isPast = activeStep > step.id;
                 return (
                   <div key={step.id} className={`flex flex-col items-center ${isActive ? '' : isPast ? 'opacity-90' : 'opacity-40'} w-40 text-center relative z-10`}>
                      <div className={`w-16 h-16 rounded-full flex items-center justify-center mb-4 transition-all duration-500 relative ${
                        isActive 
                          ? 'bg-gradient-to-br from-orange-400 to-orange-600 border-none text-black shadow-[0_10px_20px_rgba(255,87,34,0.6),inset_0_2px_4px_rgba(255,255,255,0.6)] ring-4 ring-orange-500/30 scale-110' 
                          : isPast
                          ? 'bg-gradient-to-br from-white/10 to-black/40 border border-t-white/30 border-l-white/30 border-b-black/80 border-r-black/80 text-orange-500 shadow-[0_8px_16px_rgba(0,0,0,0.4),inset_0_1px_2px_rgba(255,255,255,0.2)] ring-8 ring-orange-500/5'
                          : 'bg-gradient-to-br from-white/5 to-black/40 border border-t-white/10 border-l-white/10 text-orange-500 shadow-[0_4px_8px_rgba(0,0,0,0.3)]'
                      }`}>
                         {isActive && <div className="absolute inset-0 rounded-full animate-ping bg-orange-500/40 opacity-75"></div>}
                         {isPast ? <CheckCircle2 className="w-7 h-7 drop-shadow-md z-10" /> : <step.icon className="w-7 h-7 drop-shadow-md z-10" />}
                      </div>
                      <span className={`text-[10px] uppercase font-bold tracking-widest mb-1 ${isActive ? 'text-orange-500 drop-shadow-[0_0_5px_rgba(255,87,34,0.8)]' : 'text-orange-50 drop-shadow-sm'}`}>
                         {step.title}
                      </span>
                      <span className="text-[9px] text-orange-100/60 font-bold">{step.subtitle}</span>
                      <span className="text-[9px] text-orange-100/40 mt-2 hidden lg:block font-medium">{step.desc}</span>
                   </div>
                 )
               })}
            </div>

            {/* Live Terminal */}
            <div className="mt-auto bg-black/80 rounded-2xl border border-white/5 border-b-white/10 p-4 font-mono text-[11px] leading-relaxed overflow-hidden flex flex-col min-h-[220px] shadow-[inset_0_8px_16px_rgba(0,0,0,0.8)] relative z-10">
              <div className="flex items-center space-x-2 mb-3 text-orange-500/60 border-b border-white/5 pb-3 uppercase tracking-widest font-bold">
                <Terminal className="w-4 h-4 text-orange-500" />
                <span>Terminal Output</span>
                <span className="flex-1"></span>
                {activeStep > 1 && <span className="animate-pulse flex items-center gap-2"><span className="w-2 h-2 rounded-full bg-orange-500"></span>Active Stream</span>}
              </div>
              <div className="p-2 flex-1 overflow-y-auto space-y-1 opacity-80">
                {logs.length === 0 ? (
                  <span className="text-orange-500/40">Waiting for incoming payloads...</span>
                ) : (
                  logs.map((log, i) => (
                    <motion.div 
                      key={i} 
                      initial={{ opacity: 0, x: -10 }}
                      animate={{ opacity: 1, x: 0 }}
                      className={`${log.includes('[ALERT]') || log.includes('RANSOMWARE') ? 'text-white font-bold animate-pulse' : log.includes('[SYSTEM]') ? 'text-orange-500' : 'text-orange-100/70'}`}
                    >
                      {log}
                    </motion.div>
                  ))
                )}
                <div ref={logsEndRef} />
              </div>
            </div>
            
            <div className="mt-3 text-[10px] text-orange-500/50 font-mono leading-relaxed bg-black/30 p-3 rounded-xl border border-white/5 shadow-inner">
              <span className="font-bold text-orange-500/80 mr-1">NOTE:</span> 
              Scan coverage is incomplete (not 100%). Missing access to ring-0 kernel memory, encrypted disk sectors, and system-protected files due to unprivileged execution context. Elevate permissions for full traversal.
            </div>
          </div>

          {/* AI Result Card (col-span-1) */}
          <div className="col-span-1 flex flex-col bg-gradient-to-br from-white/10 to-black/40 backdrop-blur-2xl border border-white/10 border-t-white/20 border-l-white/20 rounded-3xl p-6 relative shadow-[0_16px_32px_0_rgba(0,0,0,0.5),inset_0_1px_0_0_rgba(255,255,255,0.2)] overflow-hidden">
            <div className="absolute inset-0 bg-gradient-to-b from-orange-500/5 to-transparent pointer-events-none" />
            <h3 className="text-xs font-mono uppercase tracking-[0.2em] text-orange-500/80 mb-6 flex items-center gap-2 font-bold relative z-10">
              <AlertTriangle className="w-4 h-4 text-orange-500 drop-shadow-[0_0_5px_rgba(255,87,34,0.8)]" />
              Agentic AI Analysis
            </h3>
            
            <div className="flex-1 flex flex-col justify-center items-center text-center relative z-10">
              {activeStep === 5 ? (
                <motion.div
                  initial={{ scale: 0.9, opacity: 0 }}
                  animate={{ scale: 1, opacity: 1 }}
                  className="w-full flex flex-col h-full justify-between"
                >
                  <div className="flex flex-col items-center flex-1 justify-center mb-6">
                    <div className="w-32 h-32 rounded-full border-8 border-black/40 flex items-center justify-center relative mb-6 shadow-[0_0_40px_rgba(255,87,34,0.5),inset_0_4px_8px_rgba(0,0,0,0.5)] bg-gradient-to-br from-orange-500/20 to-black ring-4 ring-orange-500/40">
                      <div className="text-5xl font-black text-transparent bg-clip-text bg-gradient-to-b from-orange-300 to-orange-600 drop-shadow-md">{aiResult?.riskScore || 98}</div>
                      <div className="absolute -bottom-3 bg-gradient-to-r from-orange-400 to-orange-600 text-black text-[10px] px-3 font-black py-1 rounded shadow-lg shadow-orange-500/40 uppercase tracking-widest border border-orange-300">Risk Score</div>
                    </div>
                    <h3 className="text-sm font-black text-orange-50 uppercase tracking-widest drop-shadow-md mt-4">{aiResult?.classification || 'RYUK RANSOMWARE'}</h3>
                  </div>

                  <div className="space-y-4 w-full">
                    <div className="flex items-center justify-between">
                      <span className="text-xs text-orange-100">Confidence</span>
                      <span className="text-xs font-mono text-orange-500">{aiResult?.confidence || '98.4% Match'}</span>
                    </div>
                    <div className="w-full h-2 bg-black/60 rounded-full mb-4 shadow-[inset_0_1px_3px_rgba(0,0,0,0.8)] border border-white/5">
                      <div className="h-full bg-gradient-to-r from-orange-600 to-orange-400 rounded-full shadow-[0_0_12px_rgba(255,87,34,0.8)]" style={{ width: aiResult ? `${aiResult.riskScore}%` : '98%' }}></div>
                    </div>
                    
                    <div className="text-left bg-black/60 p-4 rounded-xl border border-white/5 border-b-white/10 text-[11px] font-mono space-y-2 mt-4 shadow-[inset_0_4px_8px_rgba(0,0,0,0.5)]">
                      <div className="flex justify-between">
                        <span className="text-orange-500/60 font-bold">Vector:</span>
                        <span className="text-orange-100 font-bold">0x8F9B...2A1C</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-orange-500/60 font-bold">Action:</span>
                        <span className="text-orange-500 font-black animate-pulse drop-shadow-[0_0_5px_rgba(255,87,34,0.8)]">{aiResult?.recommendedAction || 'QUARANTINED'}</span>
                      </div>
                      <div className="text-[9px] text-orange-100/60 leading-relaxed mt-2 pt-2 border-t border-white/10">
                        {aiResult?.description || "High-entropy payload matches known Ryuk signatures."}
                      </div>
                    </div>
                  </div>
                </motion.div>
              ) : activeStep > 0 ? (
                <div className="w-full flex flex-col items-center justify-center h-full">
                  <div className="text-5xl font-black text-transparent bg-clip-text bg-gradient-to-b from-orange-300 to-orange-600 drop-shadow-[0_0_20px_rgba(255,87,34,0.6)] mb-6 animate-pulse">
                    {activeStep * 20}%
                  </div>
                  <div className="w-full max-w-[200px] h-2 bg-black/80 rounded-full shadow-[inset_0_1px_4px_rgba(0,0,0,0.9)] border border-white/10 overflow-hidden relative">
                     <div className="absolute inset-0 bg-orange-500/20 animate-pulse"></div>
                     <div className="h-full bg-gradient-to-r from-orange-600 to-orange-400 shadow-[0_0_15px_rgba(255,87,34,1)] transition-all duration-700 ease-out relative" style={{ width: `${activeStep * 20}%` }}></div>
                  </div>
                  <p className="text-[10px] uppercase tracking-widest font-mono text-center font-bold text-orange-400 mt-6 animate-pulse flex flex-col items-center gap-2">
                    <span>Active Scan In Progress...</span>
                    <span className="text-orange-500 font-black text-sm drop-shadow-[0_0_8px_rgba(255,87,34,0.8)]">
                      {Math.floor(scanTimeLeft / 60)}:{(scanTimeLeft % 60).toString().padStart(2, '0')} REMAINING
                    </span>
                  </p>
                </div>
              ) : (
                <div className="text-orange-500/40 flex flex-col items-center">
                  <div className="w-16 h-16 rounded-full bg-black/40 border border-white/5 flex items-center justify-center mb-6 shadow-[inset_0_2px_8px_rgba(0,0,0,0.5)]">
                    <Lock className="w-8 h-8 opacity-50" />
                  </div>
                  <p className="text-[11px] uppercase tracking-widest font-mono text-center font-bold">Awaiting payload extraction & analysis</p>
                </div>
              )}
            </div>
          </div>
          
        </div>
        ) : activeTab === 'Threat Intel DB' ? (
          <div className="flex-1 p-8 overflow-y-auto z-10 h-full flex flex-col gap-6">
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-4">
                <div className="w-12 h-12 rounded-xl bg-gradient-to-br from-orange-500/20 to-orange-500/5 border border-white/10 flex items-center justify-center shadow-[0_4px_12px_rgba(255,87,34,0.3),inset_0_1px_1px_rgba(255,255,255,0.2)]">
                  <Database className="w-6 h-6 text-orange-500 drop-shadow-[0_0_8px_rgba(255,87,34,0.8)]" />
                </div>
                <div>
                  <h2 className="text-3xl font-black text-orange-50 drop-shadow-md uppercase tracking-tighter">Threat Intelligence DB</h2>
                  <p className="text-[11px] text-orange-100/60 uppercase tracking-widest font-mono font-bold mt-1">Pinecone Vector Signatures</p>
                </div>
              </div>
              <div className="flex gap-4">
                 <input type="text" placeholder="SEARCH SIGNATURE..." className="bg-black/40 border border-white/10 rounded-xl px-4 py-2 text-xs font-mono text-orange-100 focus:outline-none focus:border-orange-500/50 shadow-[inset_0_2px_8px_rgba(0,0,0,0.5)] w-64" />
                 <button className="bg-gradient-to-b from-white/10 to-transparent border border-white/10 hover:border-orange-500/50 text-orange-50 px-6 py-2 rounded-xl text-xs font-bold uppercase tracking-widest shadow-[0_4px_12px_rgba(0,0,0,0.2)] transition-all">Filter</button>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {[
                { id: 'TRT-892', type: 'Ryuk Ransomware', sig: '0x8F9B...2A1C', match: 98.4, risk: 98, status: 'QUARANTINED', time: '2 mins ago' },
                { id: 'TRT-891', type: 'Cobalt Strike Beacon', sig: '0x1A2B...9C8D', match: 87.2, risk: 87, status: 'BLOCKED IP', time: '14 mins ago' },
                { id: 'TRT-890', type: 'Polymorphic Shellcode', sig: '0x4D5E...6F7A', match: 92.1, risk: 92, status: 'QUARANTINED', time: '1 hour ago' },
                { id: 'TRT-889', type: 'HermeticWiper Variant', sig: '0x9B8C...7D6E', match: 76.5, risk: 76, status: 'LOGGED', time: '3 hours ago' },
              ].map((threat, i) => (
                <div key={i} className="bg-gradient-to-br from-white/10 to-black/40 backdrop-blur-2xl border border-white/10 border-t-white/20 border-l-white/20 rounded-3xl p-6 relative shadow-[0_16px_32px_0_rgba(0,0,0,0.5),inset_0_1px_0_0_rgba(255,255,255,0.2)] overflow-hidden flex items-center justify-between">
                  <div className="absolute inset-0 bg-gradient-to-b from-orange-500/5 to-transparent pointer-events-none" />
                  
                  <div className="relative z-10 flex gap-6 items-center w-full">
                    <div className="w-20 h-20 rounded-full border-4 border-black/40 flex items-center justify-center relative shadow-[0_0_20px_rgba(255,87,34,0.3),inset_0_2px_4px_rgba(0,0,0,0.5)] bg-gradient-to-br from-orange-500/20 to-black ring-2 ring-orange-500/40 shrink-0">
                      <div className="text-2xl font-black text-transparent bg-clip-text bg-gradient-to-b from-orange-300 to-orange-600 drop-shadow-md">{threat.risk}</div>
                      <div className="absolute -bottom-2 bg-gradient-to-r from-orange-400 to-orange-600 text-black text-[8px] px-2 font-black py-0.5 rounded shadow-lg shadow-orange-500/40 uppercase tracking-widest border border-orange-300">Risk</div>
                    </div>

                    <div className="flex-1 space-y-3">
                       <div className="flex justify-between items-start">
                          <div>
                            <div className="text-[10px] text-orange-500/60 font-mono font-bold mb-1">{threat.id} &bull; {threat.time}</div>
                            <h3 className="text-sm font-black text-orange-50 uppercase tracking-widest drop-shadow-md">{threat.type}</h3>
                          </div>
                          <span className={`text-[10px] font-black px-2 py-1 rounded shadow-lg tracking-widest ${threat.status === 'QUARANTINED' ? 'bg-orange-500 text-black shadow-orange-500/40 border border-orange-300' : 'bg-black/60 text-orange-500 border border-orange-500/40 shadow-[inset_0_1px_3px_rgba(0,0,0,0.8)]'}`}>{threat.status}</span>
                       </div>

                       <div className="grid grid-cols-2 gap-4 mt-2">
                          <div className="bg-black/60 rounded-lg p-2 border border-white/5 shadow-[inset_0_2px_4px_rgba(0,0,0,0.5)] flex flex-col">
                             <span className="text-[9px] text-orange-100/40 uppercase tracking-widest font-bold mb-1">Vector Signature</span>
                             <span className="text-[11px] font-mono text-orange-100">{threat.sig}</span>
                          </div>
                          <div className="bg-black/60 rounded-lg p-2 border border-white/5 shadow-[inset_0_2px_4px_rgba(0,0,0,0.5)] flex flex-col">
                             <span className="text-[9px] text-orange-100/40 uppercase tracking-widest font-bold mb-1">Confidence</span>
                             <span className="text-[11px] font-mono text-orange-500">{threat.match}% Match</span>
                          </div>
                       </div>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        ) : activeTab === 'Settings' ? (
          <div className="flex-1 p-8 overflow-y-auto z-10 h-full">
            <div className="max-w-4xl mx-auto flex flex-col gap-8">
              <div className="flex items-center gap-4 mb-2">
                <div className="w-12 h-12 rounded-xl bg-gradient-to-br from-orange-500/20 to-orange-500/5 border border-white/10 flex items-center justify-center shadow-[0_4px_12px_rgba(255,87,34,0.3),inset_0_1px_1px_rgba(255,255,255,0.2)]">
                  <Settings className="w-6 h-6 text-orange-500 drop-shadow-[0_0_8px_rgba(255,87,34,0.8)]" />
                </div>
                <div>
                  <h2 className="text-3xl font-black text-orange-50 drop-shadow-md uppercase tracking-tighter">System Configuration</h2>
                  <p className="text-[11px] text-orange-100/60 uppercase tracking-widest font-mono font-bold mt-1">Manage JIT Engine & Integrations</p>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-6">
                {/* Engine Settings */}
                <div className="bg-gradient-to-br from-white/10 to-black/40 backdrop-blur-2xl border border-white/10 border-t-white/20 border-l-white/20 rounded-3xl p-6 relative shadow-[0_16px_32px_0_rgba(0,0,0,0.5),inset_0_1px_0_0_rgba(255,255,255,0.2)] overflow-hidden">
                  <div className="absolute inset-0 bg-gradient-to-b from-orange-500/5 to-transparent pointer-events-none" />
                  <h3 className="text-xs font-mono uppercase tracking-[0.2em] text-orange-500/80 mb-6 flex items-center gap-2 font-bold relative z-10">
                    <Cpu className="w-4 h-4 text-orange-500 drop-shadow-[0_0_5px_rgba(255,87,34,0.8)]" />
                    JIT Engine Parameters
                  </h3>
                  <div className="space-y-6 relative z-10">
                    <div className="flex items-center justify-between">
                      <div>
                        <div className="text-sm font-bold text-orange-50">Aggressive Heuristics</div>
                        <div className="text-[10px] text-orange-100/50 font-mono mt-1">Deep memory scanning</div>
                      </div>
                      <div className="w-12 h-6 bg-orange-500/20 rounded-full border border-orange-500/50 relative shadow-[inset_0_2px_4px_rgba(0,0,0,0.5)] cursor-pointer">
                         <div className="absolute right-1 top-1 w-4 h-4 bg-gradient-to-br from-orange-400 to-orange-600 rounded-full shadow-[0_0_10px_rgba(255,87,34,0.8)]" />
                      </div>
                    </div>
                    <div className="flex items-center justify-between">
                      <div>
                        <div className="text-sm font-bold text-orange-50">Auto-Quarantine</div>
                        <div className="text-[10px] text-orange-100/50 font-mono mt-1">Isolate on &gt;90% match</div>
                      </div>
                      <div className="w-12 h-6 bg-orange-500/20 rounded-full border border-orange-500/50 relative shadow-[inset_0_2px_4px_rgba(0,0,0,0.5)] cursor-pointer">
                         <div className="absolute right-1 top-1 w-4 h-4 bg-gradient-to-br from-orange-400 to-orange-600 rounded-full shadow-[0_0_10px_rgba(255,87,34,0.8)]" />
                      </div>
                    </div>
                    <div className="flex items-center justify-between">
                      <div>
                        <div className="text-sm font-bold text-orange-50">Auto-Scan Deploy</div>
                        <div className="text-[10px] text-orange-100/50 font-mono mt-1">
                          {autoScanEnabled ? `Next scan in ${Math.floor(timeToNextScan / 60)}:${(timeToNextScan % 60).toString().padStart(2, '0')}` : 'Run pipeline every 10 mins'}
                        </div>
                      </div>
                      <div 
                        onClick={() => setAutoScanEnabled(!autoScanEnabled)}
                        className={`w-12 h-6 rounded-full border relative shadow-[inset_0_2px_4px_rgba(0,0,0,0.5)] cursor-pointer transition-colors ${autoScanEnabled ? 'bg-orange-500/20 border-orange-500/50' : 'bg-black/60 border-white/10'}`}
                      >
                         <div className={`absolute top-1 w-4 h-4 rounded-full transition-all ${autoScanEnabled ? 'right-1 bg-gradient-to-br from-orange-400 to-orange-600 shadow-[0_0_10px_rgba(255,87,34,0.8)]' : 'left-1 bg-gray-500'}`} />
                      </div>
                    </div>
                    <div>
                       <div className="text-sm font-bold text-orange-50 mb-2">Sandbox Isolation Level</div>
                       <select className="w-full bg-black/60 border border-white/10 rounded-xl p-3 text-sm text-orange-100 font-mono focus:outline-none focus:border-orange-500/50 shadow-[inset_0_2px_8px_rgba(0,0,0,0.5)]">
                          <option>Level 4 (Hardware VM)</option>
                          <option>Level 3 (gVisor Pod)</option>
                          <option>Level 2 (Docker Restrict)</option>
                       </select>
                    </div>
                  </div>
                </div>

                {/* API / Integration */}
                <div className="bg-gradient-to-br from-white/10 to-black/40 backdrop-blur-2xl border border-white/10 border-t-white/20 border-l-white/20 rounded-3xl p-6 relative shadow-[0_16px_32px_0_rgba(0,0,0,0.5),inset_0_1px_0_0_rgba(255,255,255,0.2)] overflow-hidden">
                  <div className="absolute inset-0 bg-gradient-to-b from-orange-500/5 to-transparent pointer-events-none" />
                  <h3 className="text-xs font-mono uppercase tracking-[0.2em] text-orange-500/80 mb-6 flex items-center gap-2 font-bold relative z-10">
                    <Database className="w-4 h-4 text-orange-500 drop-shadow-[0_0_5px_rgba(255,87,34,0.8)]" />
                    Integrations & Endpoints
                  </h3>
                  <div className="space-y-4 relative z-10">
                    <div>
                       <div className="text-[10px] uppercase text-orange-100/60 font-bold mb-1">Kafka Broker URI</div>
                       <input type="text" value="kafka://threat-stream-us-east:9092" readOnly className="w-full bg-black/60 border border-white/10 rounded-xl p-3 text-xs text-orange-500 font-mono focus:outline-none shadow-[inset_0_2px_8px_rgba(0,0,0,0.5)]" />
                    </div>
                    <div>
                       <div className="text-[10px] uppercase text-orange-100/60 font-bold mb-1">Pinecone Vector DB Key</div>
                       <input type="password" value="*************************" readOnly className="w-full bg-black/60 border border-white/10 rounded-xl p-3 text-xs text-orange-500 font-mono focus:outline-none shadow-[inset_0_2px_8px_rgba(0,0,0,0.5)]" />
                    </div>
                    <button className="w-full mt-2 bg-gradient-to-b from-white/10 to-transparent border border-white/10 hover:border-orange-500/50 text-orange-50 py-3 rounded-xl text-xs font-bold uppercase tracking-widest shadow-[0_4px_12px_rgba(0,0,0,0.2)] transition-all">
                      Test Connections
                    </button>
                  </div>
                </div>
              </div>
            </div>
          </div>
        ) : activeTab === 'Terminal Logs' ? (
          <div className="flex-1 p-8 overflow-y-auto z-10 h-full flex flex-col">
            <div className="flex items-center gap-4 mb-6">
              <div className="w-12 h-12 rounded-xl bg-gradient-to-br from-orange-500/20 to-orange-500/5 border border-white/10 flex items-center justify-center shadow-[0_4px_12px_rgba(255,87,34,0.3),inset_0_1px_1px_rgba(255,255,255,0.2)]">
                <Terminal className="w-6 h-6 text-orange-500 drop-shadow-[0_0_8px_rgba(255,87,34,0.8)]" />
              </div>
              <div>
                <h2 className="text-3xl font-black text-orange-50 drop-shadow-md uppercase tracking-tighter">System Terminal</h2>
                <p className="text-[11px] text-orange-100/60 uppercase tracking-widest font-mono font-bold mt-1">Raw Execution & Orchestration Logs</p>
              </div>
            </div>
            
            <div className="flex-1 bg-black/80 rounded-3xl border border-white/10 border-t-white/20 p-6 font-mono text-[12px] leading-relaxed overflow-hidden flex flex-col shadow-[0_16px_32px_0_rgba(0,0,0,0.5),inset_0_8px_16px_rgba(0,0,0,0.8)] relative">
               <div className="flex items-center justify-between mb-4 text-orange-500/60 border-b border-white/5 pb-4 uppercase tracking-widest font-bold">
                 <div className="flex gap-4">
                    <span className="text-orange-500">Node: ALPHA-7</span>
                    <span>Uptime: 24:12:08</span>
                 </div>
                 <div className="flex gap-2">
                    <span className="px-3 py-1 bg-black/60 rounded border border-white/5 shadow-[inset_0_1px_3px_rgba(0,0,0,0.8)] cursor-pointer hover:text-orange-400 transition-colors">Export</span>
                    <span className="px-3 py-1 bg-black/60 rounded border border-white/5 shadow-[inset_0_1px_3px_rgba(0,0,0,0.8)] cursor-pointer hover:text-orange-400 transition-colors">Clear</span>
                 </div>
               </div>
               
               <div className="flex-1 overflow-y-auto space-y-2 opacity-90 pr-4 custom-scrollbar">
                  <div className="text-orange-500/60">[2024-03-24 10:12:44] <span className="text-orange-50">SYSTEM:</span> Core routing module online.</div>
                  <div className="text-orange-500/60">[2024-03-24 10:12:45] <span className="text-orange-50">KAFKA:</span> Connected to broker cluster (us-east-1).</div>
                  <div className="text-orange-500/60">[2024-03-24 10:15:02] <span className="text-orange-50">INGEST:</span> Stream listener bound to topic 'raw-binary-intercepts'.</div>
                  <div className="text-orange-500/60">[2024-03-24 10:18:22] <span className="text-orange-50">SANDBOX:</span> gVisor pool scaled to 12 active instances.</div>
                  <div className="text-orange-500/60">[2024-03-24 10:42:11] <span className="text-orange-50 text-red-400 font-bold animate-pulse">ALERT:</span> High-entropy payload intercepted (SHA256: 8f9b...2a1c).</div>
                  <div className="text-orange-500/60">[2024-03-24 10:42:12] <span className="text-orange-50">ROUTER:</span> Payload routed to Node #4 for JIT processing.</div>
                  <div className="text-orange-500/60">[2024-03-24 10:42:14] <span className="text-orange-50">JIT_HOOK:</span> Unicorn engine injected. Monitoring syscalls...</div>
                  <div className="text-orange-500/60">[2024-03-24 10:42:16] <span className="text-orange-50 text-red-400 font-bold">CRITICAL:</span> Process attempted to allocate +RWX memory (size: 4096).</div>
                  <div className="text-orange-500/60">[2024-03-24 10:42:17] <span className="text-orange-50 text-orange-400">DUMP:</span> Triggering memory dump of region 0x7FFF...</div>
                  <div className="text-orange-500/60">[2024-03-24 10:42:18] <span className="text-orange-50">CLASSIFIER:</span> Extracted vector sent to PyTorch ML engine.</div>
                  <div className="text-orange-500/60">[2024-03-24 10:42:20] <span className="text-orange-50">PINECONE:</span> Exact signature match found (Ryuk Ransomware).</div>
                  <div className="text-orange-500/60">[2024-03-24 10:42:21] <span className="text-orange-50">SYSTEM:</span> Quarantine protocol initiated for source IP 192.168.45.12.</div>
                  
                  {logs.map((log, i) => (
                    <div 
                      key={`live-${i}`} 
                      className={`${log.includes('[ALERT]') || log.includes('RANSOMWARE') ? 'text-white font-bold animate-pulse' : log.includes('[SYSTEM]') ? 'text-orange-500' : 'text-orange-100/80'} py-1 border-l-2 border-orange-500/20 pl-4`}
                    >
                      {log}
                    </div>
                  ))}
                  
                  <div className="flex items-center gap-2 mt-4 text-orange-500/40">
                     <span className="w-2 h-2 rounded-full bg-orange-500 animate-pulse"></span>
                     Listening for stream events...
                  </div>
               </div>
            </div>
          </div>
        ) : activeTab === 'Live Intercepts' ? (
          <div className="flex-1 p-8 overflow-y-auto z-10 h-full flex flex-col gap-6">
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-4">
                <div className="w-12 h-12 rounded-xl bg-gradient-to-br from-orange-500/20 to-orange-500/5 border border-white/10 flex items-center justify-center shadow-[0_4px_12px_rgba(255,87,34,0.3),inset_0_1px_1px_rgba(255,255,255,0.2)]">
                  <Activity className="w-6 h-6 text-orange-500 drop-shadow-[0_0_8px_rgba(255,87,34,0.8)]" />
                </div>
                <div>
                  <h2 className="text-3xl font-black text-orange-50 drop-shadow-md uppercase tracking-tighter">Live Intercepts</h2>
                  <p className="text-[11px] text-orange-100/60 uppercase tracking-widest font-mono font-bold mt-1">Real-time Stream Analysis</p>
                </div>
              </div>
              <div className="flex gap-4">
                 <button className="bg-gradient-to-b from-orange-500/20 to-orange-500/5 border border-orange-500/30 hover:border-orange-500 text-orange-400 px-6 py-2 rounded-xl text-xs font-bold uppercase tracking-widest shadow-[0_4px_12px_rgba(255,87,34,0.2)] transition-all flex items-center gap-2">
                   <div className="w-2 h-2 rounded-full bg-orange-400 animate-pulse" />
                   Live Stream Active
                 </button>
              </div>
            </div>

            <div className="flex-1 bg-black/40 rounded-3xl border border-white/10 p-6 overflow-hidden flex flex-col shadow-[inset_0_2px_8px_rgba(0,0,0,0.5)]">
               <table className="w-full text-left text-sm font-mono border-collapse">
                 <thead>
                   <tr className="text-orange-500/60 uppercase tracking-widest text-[10px] border-b border-white/10">
                     <th className="pb-4 font-bold">Timestamp</th>
                     <th className="pb-4 font-bold">Source IP</th>
                     <th className="pb-4 font-bold">Protocol</th>
                     <th className="pb-4 font-bold">Payload Size</th>
                     <th className="pb-4 font-bold">Entropy</th>
                     <th className="pb-4 font-bold text-right">Status</th>
                   </tr>
                 </thead>
                 <tbody className="text-orange-50/80 text-xs">
                   <tr className="border-b border-white/5 hover:bg-white/5 transition-colors">
                     <td className="py-4">10:45:12.334</td>
                     <td className="py-4">192.168.1.104</td>
                     <td className="py-4 text-orange-400">TCP</td>
                     <td className="py-4">4096 B</td>
                     <td className="py-4 text-red-400 font-bold">0.98</td>
                     <td className="py-4 text-right"><span className="px-2 py-1 bg-red-500/20 text-red-400 border border-red-500/30 rounded text-[10px] uppercase tracking-widest">Intercepted</span></td>
                   </tr>
                   <tr className="border-b border-white/5 hover:bg-white/5 transition-colors">
                     <td className="py-4">10:45:11.902</td>
                     <td className="py-4">10.0.0.52</td>
                     <td className="py-4 text-blue-400">UDP</td>
                     <td className="py-4">128 B</td>
                     <td className="py-4 text-orange-500">0.45</td>
                     <td className="py-4 text-right"><span className="px-2 py-1 bg-black/60 text-orange-500/60 border border-white/10 rounded text-[10px] uppercase tracking-widest">Passed</span></td>
                   </tr>
                   <tr className="border-b border-white/5 hover:bg-white/5 transition-colors">
                     <td className="py-4">10:45:10.115</td>
                     <td className="py-4">172.16.2.22</td>
                     <td className="py-4 text-orange-400">TCP</td>
                     <td className="py-4">8192 B</td>
                     <td className="py-4 text-red-400 font-bold">0.92</td>
                     <td className="py-4 text-right"><span className="px-2 py-1 bg-red-500/20 text-red-400 border border-red-500/30 rounded text-[10px] uppercase tracking-widest">Intercepted</span></td>
                   </tr>
                   <tr className="hover:bg-white/5 transition-colors">
                     <td className="py-4 text-orange-500/40">10:45:08.551</td>
                     <td className="py-4 text-orange-500/40">192.168.1.100</td>
                     <td className="py-4 text-orange-500/40">ICMP</td>
                     <td className="py-4 text-orange-500/40">64 B</td>
                     <td className="py-4 text-orange-500/40">0.12</td>
                     <td className="py-4 text-right"><span className="px-2 py-1 bg-black/60 text-orange-500/40 border border-white/10 rounded text-[10px] uppercase tracking-widest">Passed</span></td>
                   </tr>
                 </tbody>
               </table>
            </div>
          </div>
        ) : activeTab === 'Sandbox Nodes' ? (
          <div className="flex-1 p-8 overflow-y-auto z-10 h-full flex flex-col gap-6">
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-4">
                <div className="w-12 h-12 rounded-xl bg-gradient-to-br from-orange-500/20 to-orange-500/5 border border-white/10 flex items-center justify-center shadow-[0_4px_12px_rgba(255,87,34,0.3),inset_0_1px_1px_rgba(255,255,255,0.2)]">
                  <Cpu className="w-6 h-6 text-orange-500 drop-shadow-[0_0_8px_rgba(255,87,34,0.8)]" />
                </div>
                <div>
                  <h2 className="text-3xl font-black text-orange-50 drop-shadow-md uppercase tracking-tighter">Sandbox Nodes</h2>
                  <p className="text-[11px] text-orange-100/60 uppercase tracking-widest font-mono font-bold mt-1">gVisor Isolated Execution Environments</p>
                </div>
              </div>
              <div className="flex gap-4">
                 <button className="bg-gradient-to-b from-orange-500/20 to-orange-500/5 border border-orange-500/30 hover:border-orange-500 text-orange-400 px-6 py-2 rounded-xl text-xs font-bold uppercase tracking-widest shadow-[0_4px_12px_rgba(255,87,34,0.2)] transition-all flex items-center gap-2">
                   <div className="w-2 h-2 rounded-full bg-orange-400 animate-pulse" />
                   {nodesState.filter(n => n.status !== 'killed').length} Nodes Active
                 </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
              {nodesState.map((node) => (
                <div key={node.id} className="bg-black/40 rounded-3xl border border-white/10 p-6 flex flex-col shadow-[inset_0_2px_8px_rgba(0,0,0,0.5)] relative overflow-hidden group">
                  <div className={`absolute top-0 right-0 w-32 h-32 bg-gradient-to-br ${node.status === 'idle' ? 'from-orange-500/5' : node.status === 'active' ? 'from-red-500/10' : 'from-gray-500/10'} to-transparent rounded-bl-full opacity-50 pointer-events-none group-hover:opacity-100 transition-opacity`} />
                  
                  <div className="flex justify-between items-start mb-4 relative z-10">
                    <div>
                      <div className="text-orange-50 font-bold tracking-widest uppercase text-sm">Node {node.id < 10 ? `0${node.id}` : node.id}</div>
                      <div className="text-orange-500/60 font-mono text-[10px] uppercase mt-1">
                        gVisor Pod - {node.status === 'idle' ? 'Idle' : node.status === 'active' ? 'Analyzing Payload' : node.status === 'restarting' ? 'Restarting...' : 'Killed'}
                      </div>
                    </div>
                    <div className={`w-3 h-3 rounded-full ${node.status === 'idle' ? 'bg-orange-500/40' : node.status === 'active' ? 'bg-red-500 shadow-[0_0_8px_rgba(239,68,68,0.8)] animate-pulse' : node.status === 'restarting' ? 'bg-yellow-500 animate-spin' : 'bg-gray-500/40'}`} />
                  </div>
                  
                  <div className="space-y-3 font-mono text-[10px] text-orange-100/70 mt-4 relative z-10">
                    <div className="flex justify-between border-b border-white/5 pb-2">
                      <span>Memory Alloc</span>
                      <span className={`${node.memory > 3200 ? 'text-red-400' : 'text-orange-400'}`}>{node.memory} MB / 4096 MB</span>
                    </div>
                    <div className="flex justify-between border-b border-white/5 pb-2">
                      <span>CPU Utilization</span>
                      <span className={`${node.cpu > 80 ? 'text-red-400 font-bold' : 'text-orange-400'}`}>{node.cpu}%</span>
                    </div>
                    <div className="flex justify-between border-b border-white/5 pb-2">
                      <span>JIT Hooks</span>
                      <span className="text-orange-400">{node.hooks} Active</span>
                    </div>
                    <div className="flex justify-between border-b border-white/5 pb-2">
                      <span>Network I/O</span>
                      <span className="text-orange-400 text-right">
                         <div className="flex items-center gap-1"><ArrowUp className="w-3 h-3 text-red-400"/> {node.netUp} kbps</div>
                         <div className="flex items-center gap-1"><ArrowDown className="w-3 h-3 text-green-400"/> {node.netDown} kbps</div>
                      </span>
                    </div>
                  </div>
                  
                  <div className="mt-6 flex gap-2 relative z-10">
                    <button 
                      onClick={() => handleRestartNode(node.id)}
                      disabled={node.status === 'restarting' || node.status === 'killed'}
                      className="flex-1 bg-black/60 hover:bg-black/40 border border-white/5 hover:border-orange-500/30 text-orange-500/80 hover:text-orange-400 py-2 rounded-lg text-[10px] font-bold uppercase tracking-widest transition-colors flex items-center justify-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed">
                      <RefreshCw className={`w-3 h-3 ${node.status === 'restarting' ? 'animate-spin' : ''}`} /> Restart
                    </button>
                    <button 
                      onClick={() => handleKillNode(node.id)}
                      disabled={node.status === 'killed'}
                      className="flex-1 bg-black/60 hover:bg-black/40 border border-white/5 hover:border-red-500/30 text-red-500/80 hover:text-red-400 py-2 rounded-lg text-[10px] font-bold uppercase tracking-widest transition-colors flex items-center justify-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed">
                      <Trash2 className="w-3 h-3" /> Kill Pod
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        ) : (
          <div className="flex-1 flex flex-col items-center justify-center text-orange-500/40 font-mono text-sm uppercase tracking-widest z-10">
            <div className="w-20 h-20 rounded-full bg-black/40 border border-white/5 flex items-center justify-center mb-6 shadow-[inset_0_2px_8px_rgba(0,0,0,0.5)]">
              <Lock className="w-10 h-10 opacity-50" />
            </div>
            Module Offline or Restricted
          </div>
        )}
      </main>
    </div>
  );
}
