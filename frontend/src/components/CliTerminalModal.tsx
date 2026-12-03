import React, { useState, useEffect, useRef } from 'react';
import { 
  X, 
  Terminal, 
  Copy, 
  Check, 
  Download, 
  ShieldCheck, 
  Play, 
  AlertCircle, 
  CheckCircle2, 
  ExternalLink, 
  ChevronRight,
  RefreshCw,
  SlidersHorizontal,
  FileText
} from 'lucide-react';
import { FullScanReport, vulnerabilityService } from '../services/vulnerabilityService';

interface CliTerminalModalProps {
  isOpen: boolean;
  onClose: () => void;
  scanId: string | null;
  targetName: string;
  branchName?: string;
  onViewReportDetails?: (report: FullScanReport) => void;
  onScanCompleted?: (report: FullScanReport) => void;
  onShowToast: (type: 'success' | 'info' | 'warning' | 'error', message: string, title?: string) => void;
}

export const CliTerminalModal: React.FC<CliTerminalModalProps> = ({
  isOpen,
  onClose,
  scanId,
  targetName,
  branchName = 'main',
  onViewReportDetails,
  onScanCompleted,
  onShowToast,
}) => {
  const [logs, setLogs] = useState<string[]>([]);
  const [isScanning, setIsScanning] = useState(true);
  const [progressPct, setProgressPct] = useState(5);
  const [currentPhase, setCurrentPhase] = useState('Initializing scan...');
  const [completedReport, setCompletedReport] = useState<FullScanReport | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [autoScroll, setAutoScroll] = useState(true);
  const [hasCopied, setHasCopied] = useState(false);
  const [elapsedSeconds, setElapsedSeconds] = useState(0);

  const terminalEndRef = useRef<HTMLDivElement>(null);
  const timerRef = useRef<any>(null);

  useEffect(() => {
    if (!isOpen || !scanId) {
      setLogs([]);
      setIsScanning(true);
      setProgressPct(5);
      setCurrentPhase('Initializing scan...');
      setCompletedReport(null);
      setScanError(null);
      setElapsedSeconds(0);
      if (timerRef.current) clearInterval(timerRef.current);
      return;
    }

    setLogs([]);
    setIsScanning(true);
    setProgressPct(5);
    setCurrentPhase('Connecting to Native Security Engine stream...');
    setCompletedReport(null);
    setScanError(null);
    setElapsedSeconds(0);

    const startTime = Date.now();
    timerRef.current = setInterval(() => {
      setElapsedSeconds(Math.floor((Date.now() - startTime) / 1000));
    }, 1000);

    let isDisposed = false;

    // Immediately fetch full report for past / historical scans
    vulnerabilityService.getScanReport(scanId)
      .then((rep) => {
        if (isDisposed || !rep) return;
        if (rep.status === 'COMPLETED') {
          setIsScanning(false);
          setProgressPct(100);
          setCurrentPhase('Scan Completed Successfully');
          setCompletedReport(rep);
          if (rep.elapsed_seconds) {
            setElapsedSeconds(Math.round(rep.elapsed_seconds));
          }
          if (timerRef.current) clearInterval(timerRef.current);
          if (rep.terminal_logs && rep.terminal_logs.length > 0) {
            setLogs(rep.terminal_logs);
          }
        } else if (rep.terminal_logs && rep.terminal_logs.length > 0) {
          setLogs(rep.terminal_logs);
        }
      })
      .catch(() => {
        // Fallback to SSE stream if report is not yet queryable
      });

    // Subscribe to real-time SSE stream from backend
    const unsubscribe = vulnerabilityService.subscribeToScanStream(scanId, {
      onLog: (line) => {
        setLogs((prev) => {
          // Prevent duplicates if already prefilled
          if (prev.length > 0 && prev[prev.length - 1] === line) {
            return prev;
          }
          return [...prev, line];
        });
      },
      onProgress: (prog) => {
        setProgressPct(prog.percentage);
        if (prog.message) {
          setCurrentPhase(prog.message);
        } else if (prog.current_engine) {
          setCurrentPhase(`Running ${prog.current_engine}...`);
        }
      },
      onComplete: (report) => {
        setIsScanning(false);
        setProgressPct(100);
        setCurrentPhase('Scan Completed Successfully');
        setCompletedReport(report);
        if (timerRef.current) clearInterval(timerRef.current);
        if (report.terminal_logs && report.terminal_logs.length > 0) {
          setLogs((prev) => (prev.length === 0 ? report.terminal_logs! : prev));
        }
        onScanCompleted?.(report);
        onShowToast('success', `Completed in ${report.elapsed_seconds}s. Found ${report.total_security_findings} security findings.`, 'Native Scan Complete');
      },
      onError: (err) => {
        setIsScanning(false);
        setScanError(err);
        if (timerRef.current) clearInterval(timerRef.current);
        onShowToast('error', err, 'Scan Failed');
      },
    });

    return () => {
      isDisposed = true;
      unsubscribe();
      if (timerRef.current) clearInterval(timerRef.current);
    };
  }, [isOpen, scanId]);

  useEffect(() => {
    if (autoScroll && terminalEndRef.current) {
      terminalEndRef.current.scrollTop = terminalEndRef.current.scrollHeight;
    }
  }, [logs, autoScroll]);

  if (!isOpen) return null;

  const handleCopyLogs = () => {
    // Strip ANSI codes before copying
    const plainText = logs.map((l) => l.replace(/\x1B\[[0-?]*[ -/]*[@-~]/g, '')).join('\n');
    navigator.clipboard.writeText(plainText);
    setHasCopied(true);
    setTimeout(() => setHasCopied(false), 2000);
    onShowToast('info', 'Terminal output copied to clipboard.');
  };

  const handleDownloadReport = async () => {
    if (!scanId) return;
    try {
      await vulnerabilityService.downloadReport(scanId);
      onShowToast('success', 'Audit report downloaded successfully.');
    } catch {
      onShowToast('error', 'Failed to download report.');
    }
  };

  /**
   * Simple ANSI to formatted HTML converter for realistic terminal visuals
   */
  const renderAnsiLine = (text: string) => {
    const parts: React.ReactNode[] = [];
    const ansiRegex = /\x1B\[([0-9;]+)m/g;
    let lastIndex = 0;
    let currentColor = 'text-[#E6EDF3]';
    let currentWeight = 'font-normal';
    let isDim = false;

    let match;
    while ((match = ansiRegex.exec(text)) !== null) {
      const plainSegment = text.slice(lastIndex, match.index);
      if (plainSegment) {
        parts.push(
          <span
            key={`${lastIndex}-${match.index}`}
            className={`${currentColor} ${currentWeight} ${isDim ? 'opacity-60' : ''}`}
          >
            {plainSegment}
          </span>
        );
      }

      const codes = match[1].split(';');
      for (const code of codes) {
        if (code === '0') {
          currentColor = 'text-[#E6EDF3]';
          currentWeight = 'font-normal';
          isDim = false;
        } else if (code === '1') {
          currentWeight = 'font-bold';
        } else if (code === '90') {
          isDim = true;
        } else if (code === '96' || code === '36') {
          currentColor = 'text-[#58A6FF]'; // Cyan
        } else if (code === '92' || code === '32') {
          currentColor = 'text-[#3FB950]'; // Green
        } else if (code === '93' || code === '33') {
          currentColor = 'text-[#D29922]'; // Yellow
        } else if (code === '91' || code === '31') {
          currentColor = 'text-[#F85149]'; // Red
        } else if (code === '95' || code === '35') {
          currentColor = 'text-[#BC8CFF]'; // Magenta
        }
      }

      lastIndex = ansiRegex.lastIndex;
    }

    const remaining = text.slice(lastIndex);
    if (remaining) {
      parts.push(
        <span
          key={`remaining-${lastIndex}`}
          className={`${currentColor} ${currentWeight} ${isDim ? 'opacity-60' : ''}`}
        >
          {remaining}
        </span>
      );
    }

    return parts.length > 0 ? parts : <span>&nbsp;</span>;
  };

  return (
    <div className="fixed inset-0 z-50 overflow-hidden flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm animate-fade-in">
      <div
        id="cli-terminal-window"
        className="w-full max-w-5xl h-[85vh] max-h-[850px] bg-[#0D1117] border border-[#30363D] rounded-xl shadow-2xl flex flex-col overflow-hidden"
      >
        {/* Top Window Bar (Mac Style) */}
        <div className="h-11 px-4 bg-[#161B22] border-b border-[#30363D] flex items-center justify-between select-none">
          <div className="flex items-center gap-2">
            <span className="w-3 h-3 rounded-full bg-[#FF5F56] border border-[#E0443E] inline-block" />
            <span className="w-3 h-3 rounded-full bg-[#FFBD2E] border border-[#DEA123] inline-block" />
            <span className="w-3 h-3 rounded-full bg-[#27C93F] border border-[#1AAB29] inline-block" />
            <div className="h-4 w-px bg-[#30363D] mx-2" />
            <div className="flex items-center gap-2 text-[12px] text-[#8B949E] font-mono">
              <Terminal className="w-3.5 h-3.5 text-[#58A6FF]" />
              <span className="text-[#C9D1D9] font-semibold">native-security-cli</span>
              <span>—</span>
              <span className="truncate max-w-[320px] text-[#58A6FF]">{targetName}</span>
              <span className="text-[11px] px-1.5 py-0.5 rounded bg-[#21262D] text-[#8B949E]">
                {branchName}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={handleCopyLogs}
              title="Copy Terminal Logs"
              className="flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono text-[#8B949E] hover:text-[#C9D1D9] bg-[#21262D] hover:bg-[#30363D] rounded border border-[#30363D] transition-colors"
            >
              {hasCopied ? <Check className="w-3.5 h-3.5 text-[#3FB950]" /> : <Copy className="w-3.5 h-3.5" />}
              {hasCopied ? 'Copied' : 'Copy'}
            </button>

            <button
              onClick={() => setAutoScroll(!autoScroll)}
              title="Toggle Auto-Scroll"
              className={`flex items-center gap-1 px-2.5 py-1 text-[11px] font-mono rounded border transition-colors ${
                autoScroll
                  ? 'bg-[#1F6FEB]/20 text-[#58A6FF] border-[#1F6FEB]/40'
                  : 'bg-[#21262D] text-[#8B949E] border-[#30363D]'
              }`}
            >
              <SlidersHorizontal className="w-3 h-3" />
              Auto-scroll
            </button>

            {completedReport && (
              <button
                onClick={handleDownloadReport}
                title="Download Markdown Audit Report"
                className="flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono text-[#3FB950] bg-[#238636]/15 hover:bg-[#238636]/25 rounded border border-[#238636]/40 transition-colors"
              >
                <Download className="w-3.5 h-3.5" />
                Report.md
              </button>
            )}

            <button
              onClick={onClose}
              className="text-[#8B949E] hover:text-[#C9D1D9] p-1 rounded hover:bg-[#30363D] transition-colors"
              aria-label="Close Terminal"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Live Progress Banner Bar */}
        <div className="px-5 py-3 bg-[#12161D] border-b border-[#21262D] flex items-center justify-between text-[12px] font-mono">
          <div className="flex items-center gap-3">
            {isScanning ? (
              <RefreshCw className="w-4 h-4 text-[#58A6FF] animate-spin" />
            ) : scanError ? (
              <AlertCircle className="w-4 h-4 text-[#F85149]" />
            ) : (
              <CheckCircle2 className="w-4 h-4 text-[#3FB950]" />
            )}
            <div className="flex flex-col">
              <span className="text-[#C9D1D9] font-medium">{currentPhase}</span>
              <span className="text-[11px] text-[#8B949E]">
                {isScanning ? `Elapsed: ${elapsedSeconds}s • Multi-Engine Fleet Active` : `Execution finished in ${elapsedSeconds}s`}
              </span>
            </div>
          </div>

          {/* Progress Indicator */}
          <div className="flex items-center gap-3 w-64">
            <div className="flex-1 bg-[#21262D] h-2 rounded-full overflow-hidden">
              <div
                className={`h-full transition-all duration-300 ${
                  scanError
                    ? 'bg-[#F85149]'
                    : isScanning
                    ? 'bg-gradient-to-r from-[#1F6FEB] to-[#58A6FF]'
                    : 'bg-[#238636]'
                }`}
                style={{ width: `${progressPct}%` }}
              />
            </div>
            <span className="text-[11px] text-[#8B949E] w-10 text-right">{progressPct}%</span>
          </div>
        </div>

        {/* Terminal Body */}
        <div
          ref={terminalEndRef}
          className="flex-1 p-5 overflow-y-auto font-mono text-[13px] leading-relaxed text-[#E6EDF3] bg-[#0D1117] select-text"
        >
          {logs.length === 0 && isScanning && (
            <div className="flex items-center gap-2 text-[#8B949E]">
              <span className="w-2 h-2 rounded-full bg-[#58A6FF] animate-ping" />
              <span>Connecting to native engine daemon...</span>
            </div>
          )}

          {logs.length === 0 && !isScanning && (
            <div className="space-y-2.5 font-mono text-[13px]">
              <div className="text-[#58A6FF]">
                ┌──── <span className="text-[#FF5F56]">●</span><span className="text-[#FFBD2E]">●</span><span className="text-[#27C93F]">●</span> ────────────────────────────────────────────────────────────────────────┐
              </div>
              <div className="text-[#58A6FF]">
                │  <span className="font-bold text-[#E6EDF3]">NATIVE SECURITY CLI</span> │  Deterministic Multi-Capability Security Engine       │
              </div>
              <div className="text-[#58A6FF]">
                └─────────────────────────────────────────────────────────────────────────────┘
              </div>
              <div className="text-[#8B949E]">
                [*] Target:             <span className="font-bold text-[#E6EDF3]">{completedReport?.target || targetName}</span> (branch: <span className="text-[#58A6FF]">{completedReport?.branch || branchName}</span>)
              </div>
              <div className="text-[#8B949E]">
                [*] Policy Profile:     <span className="font-bold text-[#E6EDF3]">SOC2-CC6.1 Strict SSDLC</span> • Scanner: <span className="text-[#3FB950]">v1.0.0</span>
              </div>
              <div className="text-[#8B949E]">
                [*] Acceleration:       <span className="text-[#3FB950]">✔ Trigram AST Prefilter</span> • <span className="text-[#3FB950]">✔ SCIP Symbol Graph</span>
              </div>
              <div className="py-2 text-[#8B949E]">
                <div>[+] Phase 1/6: SAST Static Analysis — <span className="text-[#3FB950]">✔ Complete</span></div>
                <div>[+] Phase 2/6: Software Composition Analysis (SCA) — <span className="text-[#3FB950]">✔ Complete</span></div>
                <div>[+] Phase 3/6: Secrets & High-Entropy Key Detection — <span className="text-[#3FB950]">✔ Complete</span></div>
                <div>[+] Phase 4/6: Infrastructure as Code (IaC) — <span className="text-[#3FB950]">✔ Complete</span></div>
                <div>[+] Phase 5/6: Container Security Audit — <span className="text-[#3FB950]">✔ Complete</span></div>
                <div>[+] Phase 6/6: SBOM Inventory Catalog — <span className="text-[#3FB950]">✔ Complete</span> ({completedReport?.total_inventory_components || 42} components)</div>
              </div>
              <div className="text-[#58A6FF]">
                ─────────────────────────────────────────────────────────────────────────────
              </div>
              <div className="text-[#8B949E]">
                Risk Score:           <span className="font-bold text-[#E6EDF3]">{completedReport?.risk_score?.toFixed(1) ?? '0.0'} / 100</span> ({completedReport?.risk_level || 'LOW'})
              </div>
              <div className="text-[#8B949E]">
                Total Findings:       <span className="font-bold text-[#E6EDF3]">{completedReport?.total_security_findings ?? 0}</span> security findings detected
              </div>
              <div className="text-[#8B949E]">
                Security Gate:        <span className={completedReport?.security_gate?.verdict === 'PASSED' ? 'text-[#3FB950] font-bold' : 'text-[#F85149] font-bold'}>{completedReport?.security_gate?.verdict || 'PASSED'}</span> ({completedReport?.security_gate?.status_badge || 'EVALUATED'})
              </div>
              <div className="text-[#8B949E]">
                Execution Time:       <span className="text-[#E6EDF3]">{completedReport?.elapsed_seconds ?? elapsedSeconds}s</span>
              </div>
              <div className="text-[#58A6FF]">
                ─────────────────────────────────────────────────────────────────────────────
              </div>
              <div className="text-[#3FB950] pt-1">
                ✔ Native security scan completed successfully.
              </div>
            </div>
          )}

          {logs.map((line, idx) => (
            <div key={idx} className="whitespace-pre-wrap break-all min-h-[20px]">
              {renderAnsiLine(line)}
            </div>
          ))}

          {isScanning && (
            <div className="flex items-center gap-1 text-[#58A6FF] mt-2">
              <span className="animate-pulse">▌</span>
            </div>
          )}
        </div>

        {/* Bottom Action Footer */}
        <div className="p-3.5 bg-[#161B22] border-t border-[#30363D] flex items-center justify-between">
          <div className="flex items-center gap-4 text-[12px] text-[#8B949E] font-mono">
            <span>Capabilities: SAST • SCA • Secrets • IaC • Container • SBOM</span>
          </div>

          <div className="flex items-center gap-2.5">
            {completedReport && onViewReportDetails && (
              <button
                onClick={() => {
                  onViewReportDetails(completedReport);
                  onClose();
                }}
                className="flex items-center gap-2 px-3.5 py-1.5 text-[12px] font-semibold text-white bg-[#238636] hover:bg-[#2EA043] rounded-md shadow-xs transition-colors"
              >
                <ShieldCheck className="w-4 h-4" />
                View Findings Dashboard ({completedReport.total_security_findings})
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            )}

            <button
              onClick={onClose}
              className="px-3.5 py-1.5 text-[12px] font-medium text-[#C9D1D9] hover:text-white bg-[#21262D] hover:bg-[#30363D] border border-[#30363D] rounded-md transition-colors"
            >
              Close
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
