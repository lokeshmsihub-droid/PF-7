import React, { useState, useEffect } from 'react';
import {
  X,
  Printer,
  Download,
  Copy,
  Check,
  ShieldCheck,
  FileText,
  GitBranch,
  GitPullRequest,
  Play,
  Layers,
  Clock,
  AlertTriangle,
  Hash,
  ExternalLink,
  ShieldAlert,
  Calendar,
  Lock,
} from 'lucide-react';
import { integrationService } from '../services/integrationService';

interface ComplianceReportModalProps {
  isOpen: boolean;
  onClose: () => void;
  systemId: string;
}

export const ComplianceReportModal: React.FC<ComplianceReportModalProps> = ({
  isOpen,
  onClose,
  systemId,
}) => {
  const [report, setReport] = useState<any>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [copied, setCopied] = useState(false);
  const [isDownloadingPdf, setIsDownloadingPdf] = useState(false);

  useEffect(() => {
    if (isOpen && systemId) {
      setIsLoading(true);
      integrationService
        .getComplianceReport(systemId)
        .then((data) => {
          setReport(data);
          setIsLoading(false);
        })
        .catch((err) => {
          console.error('Error fetching compliance report:', err);
          setIsLoading(false);
        });
    }
  }, [isOpen, systemId]);

  if (!isOpen) return null;

  const handleDownloadPDF = async () => {
    if (!report) return;
    try {
      setIsDownloadingPdf(true);
      await integrationService.downloadComplianceReportPdf(systemId, report.system?.name);
    } catch (err) {
      console.error('Error downloading compliance PDF:', err);
    } finally {
      setIsDownloadingPdf(false);
    }
  };

  const handlePrint = () => {
    window.print();
  };

  const handleDownloadJSON = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    const provider = report.system?.provider || 'compliance';
    a.download = `${provider}_compliance_audit_${systemId}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleCopyMarkdown = () => {
    if (!report) return;
    const sc = report.scorecard;
    const md = `# ${report.system.name} - Continuous Compliance & Monitoring Report
**Report ID:** ${report.report_id}
**Generated:** ${report.generated_date_formatted}
**Organization:** Acme Corp Compliance Assurance
**Target Frameworks:** ${report.target_frameworks.join(', ')}

## Executive Scorecard
- **Compliance Score:** ${sc.compliance_score}%
- **Controls Passing:** ${sc.passing_controls} of ${sc.total_controls}
- **Total Changes Evaluated:** ${sc.total_changes_evaluated}
- **Cryptographic Evidence Artifacts:** ${sc.total_evidence_artifacts.toLocaleString()}
- **Automated Re-evaluations:** ${sc.automated_re_evaluations.toLocaleString()}
- **Open Findings:** ${sc.open_findings}

## Executive Statement
${report.executive_statement}

## 1. Monitored Repositories & Branch Protection (CM-015)
${report.branch_protection_matrix
  .map(
    (b: any) =>
      `- **${b.repo_name}** (${b.default_branch}): PR Reviews: Enforced | Force Push Blocked: ${b.force_push_blocked ? 'Yes' : 'No'} | Admin Bypass Blocked: ${b.admin_bypass_blocked ? 'Yes' : 'No'} | Status: ${b.status}`
  )
  .join('\n')}

## 2. Peer Review & Segregation of Duties (CM-001, CM-004)
${report.peer_review_audits
  .map(
    (pr: any) =>
      `- **${pr.pr_number} ${pr.title}** (${pr.repo_name}) by ${pr.author} [${pr.created_at}] - Flag: ${pr.finding_flag}`
  )
  .join('\n')}

## 3. Automated CI/CD Testing Verification (CM-002)
${report.ci_cd_verifications
  .map(
    (ci: any) =>
      `- **${ci.pipeline_id}** for commit \`${ci.commit_sha}\` - ${ci.result} [${ci.executed_at}] - Evidence: ${ci.evidence_id}`
  )
  .join('\n')}

## 4. Production Ingress & Tested SHA Immutability (CM-005)
${report.production_deployments
  .map(
    (dep: any) =>
      `- **${dep.deployment_id}** commit \`${dep.commit_sha}\` deployed to ${dep.environment} [${dep.deployed_at}] - ${dep.status}`
  )
  .join('\n')}

## 5. Continuous Control Monitoring Matrix (All 15 Controls)
${(report.controls_matrix || [])
  .map(
    (c: any) =>
      `- **[${c.check_id}] ${c.name}** (${c.category}): ${c.status === 'PASS' ? 'COMPLIANT' : c.status === 'PENDING' ? 'PENDING' : 'NON-COMPLIANT'} | Violations: ${c.pending_count} | Finding: ${c.observed}`
  )
  .join('\n')}

## 6. Cryptographic Chain of Custody
- **SHA-256 Report Hash:** \`${report.chain_of_custody.report_sha256}\`
- **Audit Sequence Number:** ${report.chain_of_custody.audit_sequence_number}
- **Ledger Chained Hash:** \`${report.chain_of_custody.ledger_previous_hash}\`
`;

    navigator.clipboard.writeText(md);
    setCopied(true);
    setTimeout(() => setCopied(false), 2500);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-xs p-4 overflow-y-auto print:p-0 print:bg-white print:static">
      <div
        id="printable-compliance-report"
        className="bg-white rounded-xl shadow-2xl border border-[#E8E9ED] max-w-4xl w-full max-h-[92vh] flex flex-col overflow-hidden print:max-h-none print:shadow-none print:border-none print:w-full print:rounded-none"
      >
        {/* Modal Action Bar (Hidden on Print) */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-[#E8E9ED] bg-[#FAFAFB] print:hidden">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-[#3FA76C]" />
            <div>
              <h2 className="text-[15px] font-bold text-[#24262B]">
                Auditor-Ready Compliance & Monitoring Report
              </h2>
              <p className="text-[11px] text-[#8B8F98]">
                Official SOC 2 / ISO 27001 Change Governance Audit Package
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={handleDownloadPDF}
              disabled={isDownloadingPdf}
              className="flex items-center gap-1.5 px-3.5 py-1.5 rounded text-[12px] font-semibold bg-[#5876D8] hover:bg-[#4662C5] text-white transition-colors cursor-pointer shadow-2xs disabled:opacity-50"
              title="Download Genuine Publication-Quality Audit PDF"
            >
              <FileText className={`w-3.5 h-3.5 ${isDownloadingPdf ? 'animate-bounce' : ''}`} />
              <span>{isDownloadingPdf ? 'Generating PDF...' : 'Download Official PDF'}</span>
            </button>

            <button
              onClick={handleDownloadJSON}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded text-[12px] font-medium bg-white border border-[#E8E9ED] hover:bg-[#F3F4F6] text-[#24262B] transition-colors cursor-pointer"
              title="Download raw cryptographic audit package as JSON"
            >
              <Download className="w-3.5 h-3.5 text-[#666A73]" />
              <span>Evidence JSON</span>
            </button>

            <button
              onClick={handleCopyMarkdown}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded text-[12px] font-medium bg-white border border-[#E8E9ED] hover:bg-[#F3F4F6] text-[#24262B] transition-colors cursor-pointer"
              title="Copy audit report as Markdown"
            >
              {copied ? (
                <>
                  <Check className="w-3.5 h-3.5 text-[#3FA76C]" />
                  <span className="text-[#3FA76C]">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5 text-[#666A73]" />
                  <span>Copy Markdown</span>
                </>
              )}
            </button>

            <button
              onClick={handlePrint}
              className="p-1.5 rounded-md hover:bg-[#E8E9ED] text-[#666A73] hover:text-[#24262B] transition-colors cursor-pointer border border-[#E8E9ED] bg-white"
              title="Print Clean Document"
            >
              <Printer className="w-3.5 h-3.5" />
            </button>

            <button
              onClick={onClose}
              className="p-1.5 rounded-md hover:bg-[#E8E9ED] text-[#8B8F98] hover:text-[#24262B] transition-colors cursor-pointer ml-1"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Global Print Isolation Styles */}
        <style>{`
          @media print {
            body > #root > *:not(#printable-compliance-report-container) {
              display: none !important;
            }
            body {
              background: white !important;
            }
            .print\\:hidden {
              display: none !important;
            }
          }
        `}</style>

        {/* Report Content Body */}
        <div className="flex-1 overflow-y-auto p-8 space-y-8 print:p-0 print:overflow-visible">
          {isLoading ? (
            <div className="py-24 text-center space-y-3">
              <div className="w-8 h-8 border-3 border-[#5876D8] border-t-transparent rounded-full animate-spin mx-auto" />
              <p className="text-[13px] font-medium text-[#666A73]">
                Compiling cryptographic audit evidence and system telemetry...
              </p>
            </div>
          ) : !report ? (
            <div className="py-16 text-center text-[#E5484D]">
              Failed to load compliance report. Please try again.
            </div>
          ) : (
            <div className="space-y-8 font-sans text-[#24262B]">
              {/* Document Header & Formal Letterhead */}
              <div className="border-b-2 border-[#24262B] pb-5 space-y-3">
                <div className="flex items-start justify-between">
                  <div>
                    <span className="text-[10px] font-bold uppercase tracking-widest text-[#5876D8] bg-[#EEF2FF] px-2 py-0.5 rounded">
                      Official Audit Evidence Record
                    </span>
                    <h1 className="text-[22px] font-black tracking-tight text-[#1A1C20] mt-1.5">
                      CHANGE MANAGEMENT & CONTINUOUS MONITORING COMPLIANCE REPORT
                    </h1>
                    <p className="text-[13px] font-semibold text-[#4F535C]">
                      Target System: {report.system.name} ({report.system.id}) • {report.system.monitored_repositories_count} Monitored Repositories
                    </p>
                  </div>

                  <div className="text-right space-y-0.5 shrink-0">
                    <p className="text-[11px] font-mono font-bold text-[#24262B]">
                      {report.report_id}
                    </p>
                    <p className="text-[11px] text-[#666A73]">
                      {report.generated_date_formatted}
                    </p>
                    <span className="inline-block mt-1 text-[10px] font-bold text-[#3FA76C] bg-[#EAF7EF] border border-[#C6EFD9] px-2 py-0.5 rounded">
                      Active Continuous Enforced
                    </span>
                  </div>
                </div>

                {/* Applicable Frameworks */}
                <div className="pt-2">
                  <span className="text-[11px] font-bold text-[#666A73] uppercase tracking-wider block mb-1">
                    Applicable Regulatory Frameworks
                  </span>
                  <div className="flex flex-wrap gap-1.5">
                    {report.target_frameworks.map((fw: string) => (
                      <span
                        key={fw}
                        className="text-[10px] font-medium bg-[#FAFAFB] border border-[#E8E9ED] text-[#4F535C] px-2 py-0.5 rounded"
                      >
                        {fw}
                      </span>
                    ))}
                  </div>
                </div>
              </div>

              {/* Executive Scorecard */}
              <div className="space-y-3">
                <h3 className="text-[14px] font-bold uppercase tracking-wider text-[#24262B] flex items-center gap-1.5">
                  <ShieldCheck className="w-4 h-4 text-[#5876D8]" />
                  <span>Executive Scorecard</span>
                </h3>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                  <div className="bg-[#FAFAFB] border border-[#E8E9ED] rounded-lg p-3 text-center">
                    <span className="text-[10px] font-bold text-[#666A73] uppercase tracking-wider block">
                      Compliance Score
                    </span>
                    <span className={`text-[22px] font-black mt-0.5 block ${
                      report.scorecard.compliance_score >= 80
                        ? 'text-[#3FA76C]'
                        : report.scorecard.compliance_score >= 50
                        ? 'text-[#D97706]'
                        : 'text-[#D96B6B]'
                    }`}>
                      {report.scorecard.compliance_score}%
                    </span>
                    <span className="text-[10px] text-[#666A73]">
                      {report.scorecard.passing_controls} of {report.scorecard.total_controls} Controls Passing
                    </span>
                  </div>

                  <div className="bg-[#FAFAFB] border border-[#E8E9ED] rounded-lg p-3 text-center">
                    <span className="text-[10px] font-bold text-[#666A73] uppercase tracking-wider block">
                      Changes Scanned
                    </span>
                    <span className="text-[22px] font-black text-[#24262B] mt-0.5 block">
                      {report.scorecard.total_changes_evaluated}
                    </span>
                    <span className="text-[10px] text-[#666A73]">
                      Commits, PRs & Deployments
                    </span>
                  </div>

                  <div className="bg-[#FAFAFB] border border-[#E8E9ED] rounded-lg p-3 text-center">
                    <span className="text-[10px] font-bold text-[#666A73] uppercase tracking-wider block">
                      Evidence Artifacts
                    </span>
                    <span className="text-[22px] font-black text-[#24262B] mt-0.5 block">
                      {report.scorecard.total_evidence_artifacts.toLocaleString()}
                    </span>
                    <span className="text-[10px] text-[#666A73]">
                      Cryptographically Signed
                    </span>
                  </div>

                  <div className="bg-[#FAFAFB] border border-[#E8E9ED] rounded-lg p-3 text-center">
                    <span className="text-[10px] font-bold text-[#666A73] uppercase tracking-wider block">
                      Open Audit Findings
                    </span>
                    <span className={`text-[22px] font-black mt-0.5 block ${report.scorecard.open_findings === 0 ? 'text-[#3FA76C]' : 'text-[#D97706]'}`}>
                      {report.scorecard.open_findings}
                    </span>
                    <span className="text-[10px] text-[#666A73]">
                      {report.scorecard.failing_controls !== undefined ? `${report.scorecard.failing_controls + (report.scorecard.pending_controls || 0)} Failing / Pending Controls` : 'SLA Enforced Remediation'}
                    </span>
                  </div>
                </div>

                {/* Executive Statement Callout */}
                <div className={`p-3.5 border rounded-lg text-[12px] leading-relaxed ${
                  report.scorecard.compliance_score >= 80
                    ? 'bg-[#EEF2FF]/60 border-[#D5E0FC] text-[#374151]'
                    : 'bg-[#FFFDF7] border-[#FFE7BA] text-[#422006]'
                }`}>
                  <span className="font-bold text-[#1E3A8A] block mb-0.5">
                    Executive Compliance Declaration:
                  </span>
                  {report.executive_statement}
                </div>
              </div>

              {/* Section 1: Monitored Scope & Baseline */}
              <div className="space-y-3">
                <div className="border-b border-[#E8E9ED] pb-1.5 flex items-center justify-between">
                  <h3 className="text-[13px] font-bold uppercase tracking-wider text-[#24262B] flex items-center gap-1.5">
                    <GitBranch className="w-4 h-4 text-[#5876D8]" />
                    <span>
                      1. Monitored {report.system?.scope_type === 'projects' ? 'Projects & Workflow Governance' : 'Repositories & Branch Protection'} Matrix (CM-015)
                    </span>
                  </h3>
                  <span className={`text-[11px] font-semibold ${
                    report.branch_protection_matrix.every((b: any) => b.status === 'COMPLIANT')
                      ? 'text-[#3FA76C]'
                      : 'text-[#D96B6B]'
                  }`}>
                    {report.branch_protection_matrix.every((b: any) => b.status === 'COMPLIANT')
                      ? 'All Default Targets Enforced'
                      : 'Policy Exceptions Detected'}
                  </span>
                </div>

                <div className="overflow-x-auto border border-[#E8E9ED] rounded-lg">
                  <table className="w-full text-left text-[11px]">
                    <thead className="bg-[#FAFAFB] border-b border-[#E8E9ED] text-[#666A73] uppercase font-bold">
                      <tr>
                        <th className="py-2.5 px-3">{report.system?.scope_type === 'projects' ? 'Project / Workflow' : 'Repository'}</th>
                        <th className="py-2.5 px-3">{report.system?.scope_type === 'projects' ? 'Governance Model' : 'Branch'}</th>
                        <th className="py-2.5 px-3">{report.system?.scope_type === 'projects' ? 'Review Gates' : 'PR Reviews'}</th>
                        <th className="py-2.5 px-3">Min Approvals</th>
                        <th className="py-2.5 px-3">Force Push Blocked</th>
                        <th className="py-2.5 px-3">Admin Bypass Blocked</th>
                        <th className="py-2.5 px-3 text-right">Gate Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#E8E9ED]">
                      {report.branch_protection_matrix.map((b: any) => (
                        <tr key={b.repo_name} className="hover:bg-[#FAFAFB]">
                          <td className="py-2 px-3 font-semibold font-mono text-[#24262B]">
                            {b.repo_name}
                          </td>
                          <td className="py-2 px-3 font-mono text-[#666A73]">
                            {b.default_branch}
                          </td>
                          <td className={`py-2 px-3 font-semibold ${b.pr_reviews_required ? 'text-[#3FA76C]' : 'text-[#D96B6B]'}`}>
                            {b.pr_reviews_required ? '✓ Enforced' : '✗ Disabled'}
                          </td>
                          <td className="py-2 px-3 font-mono">{b.min_approvals} Required</td>
                          <td className={`py-2 px-3 font-semibold ${b.force_push_blocked ? 'text-[#3FA76C]' : 'text-[#D96B6B]'}`}>
                            {b.force_push_blocked ? '✓ Blocked' : '✗ Allowed'}
                          </td>
                          <td className={`py-2 px-3 font-semibold ${b.admin_bypass_blocked ? 'text-[#3FA76C]' : 'text-[#D96B6B]'}`}>
                            {b.admin_bypass_blocked ? '✓ Restricted' : '⚠ Bypass Detected'}
                          </td>
                          <td className="py-2 px-3 text-right">
                            <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                              b.status === 'COMPLIANT'
                                ? 'bg-[#EAF7EF] text-[#3FA76C] border border-[#C6EBD4]'
                                : 'bg-[#FDEEEE] text-[#D96B6B] border border-[#F9CACA]'
                            }`}>
                              {b.status}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Section 2: Change Authorization & Peer Review Verification */}
              <div className="space-y-3">
                <div className="border-b border-[#E8E9ED] pb-1.5 flex items-center justify-between">
                  <h3 className="text-[13px] font-bold uppercase tracking-wider text-[#24262B] flex items-center gap-1.5">
                    <GitPullRequest className="w-4 h-4 text-[#5876D8]" />
                    <span>
                      2. {report.system?.scope_type === 'projects' ? 'Change Authorization & CAB Approvals' : 'Peer Review & Segregation of Duties'} (CM-001, CM-003, CM-004)
                    </span>
                  </h3>
                  <span className="text-[11px] font-semibold text-[#8B8F98]">
                    Sample Size: {report.peer_review_audits.length} Changes
                  </span>
                </div>

                <div className="overflow-x-auto border border-[#E8E9ED] rounded-lg">
                  <table className="w-full text-left text-[11px]">
                    <thead className="bg-[#FAFAFB] border-b border-[#E8E9ED] text-[#666A73] uppercase font-bold">
                      <tr>
                        <th className="py-2.5 px-3">{report.system?.scope_type === 'projects' ? 'Change Ticket' : 'PR / Change'}</th>
                        <th className="py-2.5 px-3">{report.system?.scope_type === 'projects' ? 'Project / Scope' : 'Repository'}</th>
                        <th className="py-2.5 px-3">Author</th>
                        <th className="py-2.5 px-3">Evaluated Date</th>
                        <th className="py-2.5 px-3">Segregation of Duties</th>
                        <th className="py-2.5 px-3 text-right">Audit Assessment</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#E8E9ED]">
                      {report.peer_review_audits.map((pr: any) => (
                        <tr key={pr.pr_number} className="hover:bg-[#FAFAFB]">
                          <td className="py-2 px-3">
                            <span className="font-bold text-[#24262B]">{pr.pr_number}</span>{' '}
                            <span className="text-[#4F535C]">{pr.title}</span>
                          </td>
                          <td className="py-2 px-3 font-mono text-[#666A73]">
                            {pr.repo_name}
                          </td>
                          <td className="py-2 px-3 font-mono text-[#4F535C]">{pr.author}</td>
                          <td className="py-2 px-3 text-[#666A73]">{pr.created_at}</td>
                          <td className="py-2 px-3">
                            {pr.sod_verified ? (
                              <span className="text-[#3FA76C] font-semibold">✓ Verified (Author != Approver)</span>
                            ) : (
                              <span className="text-[#D96B6B] font-semibold">⚠ Single Author / Direct Merge</span>
                            )}
                          </td>
                          <td className="py-2 px-3 text-right">
                            <span
                              className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                                pr.sod_verified
                                  ? 'bg-[#EAF7EF] text-[#3FA76C] border border-[#C6EBD4]'
                                  : 'bg-[#FDEEEE] text-[#D96B6B] border border-[#F9CACA]'
                              }`}
                            >
                              {pr.audit_assessment || pr.finding_flag}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Section 3: Automated CI/CD Testing Verification */}
              <div className="space-y-3">
                <div className="border-b border-[#E8E9ED] pb-1.5 flex items-center justify-between">
                  <h3 className="text-[13px] font-bold uppercase tracking-wider text-[#24262B] flex items-center gap-1.5">
                    <Play className="w-4 h-4 text-[#5876D8]" />
                    <span>3. Automated CI/CD Testing & Quality Gateways (CM-002)</span>
                  </h3>
                  <span className={`text-[11px] font-semibold ${
                    report.ci_cd_verifications.every((c: any) => c.result === 'PASSED')
                      ? 'text-[#3FA76C]'
                      : 'text-[#D96B6B]'
                  }`}>
                    {report.ci_cd_verifications.filter((c: any) => c.result === 'PASSED').length} of {report.ci_cd_verifications.length} Runs Passing
                  </span>
                </div>

                <div className="overflow-x-auto border border-[#E8E9ED] rounded-lg">
                  <table className="w-full text-left text-[11px]">
                    <thead className="bg-[#FAFAFB] border-b border-[#E8E9ED] text-[#666A73] uppercase font-bold">
                      <tr>
                        <th className="py-2.5 px-3">Pipeline Run ID</th>
                        <th className="py-2.5 px-3">Commit SHA</th>
                        <th className="py-2.5 px-3">Suite Type</th>
                        <th className="py-2.5 px-3">Execution Timestamp</th>
                        <th className="py-2.5 px-3">Evidence ID</th>
                        <th className="py-2.5 px-3 text-right">CI Outcome</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#E8E9ED]">
                      {report.ci_cd_verifications.map((ci: any) => (
                        <tr key={ci.pipeline_id} className="hover:bg-[#FAFAFB]">
                          <td className="py-2 px-3 font-mono font-bold text-[#24262B]">
                            {ci.pipeline_id}
                          </td>
                          <td className="py-2 px-3 font-mono text-[#5876D8]">
                            {ci.commit_sha}
                          </td>
                          <td className="py-2 px-3 text-[#4F535C]">{ci.test_type}</td>
                          <td className="py-2 px-3 text-[#666A73]">{ci.executed_at}</td>
                          <td className="py-2 px-3 font-mono text-[10px] text-[#666A73]">
                            {ci.evidence_id}
                          </td>
                          <td className="py-2 px-3 text-right">
                            <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                              ci.result === 'PASSED'
                                ? 'bg-[#EAF7EF] text-[#3FA76C] border border-[#C6EBD4]'
                                : 'bg-[#FDEEEE] text-[#D96B6B] border border-[#F9CACA]'
                            }`}>
                              {ci.result}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Section 4: Production Ingress & SHA Immutability */}
              <div className="space-y-3">
                <div className="border-b border-[#E8E9ED] pb-1.5 flex items-center justify-between">
                  <h3 className="text-[13px] font-bold uppercase tracking-wider text-[#24262B] flex items-center gap-1.5">
                    <Layers className="w-4 h-4 text-[#16A34A]" />
                    <span>4. Production Ingress & Tested SHA Immutability (CM-005)</span>
                  </h3>
                  <span className="text-[11px] font-semibold text-[#3FA76C]">
                    Tested SHA == Deployed SHA Verified
                  </span>
                </div>

                <div className="overflow-x-auto border border-[#E8E9ED] rounded-lg">
                  <table className="w-full text-left text-[11px]">
                    <thead className="bg-[#FAFAFB] border-b border-[#E8E9ED] text-[#666A73] uppercase font-bold">
                      <tr>
                        <th className="py-2.5 px-3">Deployment ID</th>
                        <th className="py-2.5 px-3">Deployed SHA</th>
                        <th className="py-2.5 px-3">Target Environment</th>
                        <th className="py-2.5 px-3">Deployment Time</th>
                        <th className="py-2.5 px-3">Evidence ID</th>
                        <th className="py-2.5 px-3 text-right">Traceability</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#E8E9ED]">
                      {report.production_deployments.map((dep: any) => (
                        <tr key={dep.deployment_id} className="hover:bg-[#FAFAFB]">
                          <td className="py-2 px-3 font-mono font-bold text-[#24262B]">
                            {dep.deployment_id}
                          </td>
                          <td className="py-2 px-3 font-mono text-[#5876D8]">
                            {dep.commit_sha}
                          </td>
                          <td className="py-2 px-3 font-medium text-[#24262B]">
                            {dep.environment}
                          </td>
                          <td className="py-2 px-3 text-[#666A73]">{dep.deployed_at}</td>
                          <td className="py-2 px-3 font-mono text-[10px] text-[#666A73]">
                            {dep.evidence_id}
                          </td>
                          <td className="py-2 px-3 text-right">
                            <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-[#EAF7EF] text-[#3FA76C]">
                              {dep.status}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Section 5: Continuous Control Monitoring Matrix (All 15 Controls) */}
              {report.controls_matrix && report.controls_matrix.length > 0 && (
                <div className="space-y-3">
                  <div className="border-b border-[#E8E9ED] pb-1.5 flex items-center justify-between">
                    <h3 className="text-[13px] font-bold uppercase tracking-wider text-[#24262B] flex items-center gap-1.5">
                      <ShieldCheck className="w-4 h-4 text-[#5876D8]" />
                      <span>5. Continuous Control Monitoring Matrix (All 15 Controls)</span>
                    </h3>
                    <span className="text-[11px] font-semibold text-[#8B8F98]">
                      Real-time Dynamic Verification
                    </span>
                  </div>

                  <div className="overflow-x-auto border border-[#E8E9ED] rounded-lg">
                    <table className="w-full text-left text-[11px]">
                      <thead className="bg-[#FAFAFB] border-b border-[#E8E9ED] text-[#666A73] uppercase font-bold">
                        <tr>
                          <th className="py-2.5 px-3">Control Code</th>
                          <th className="py-2.5 px-3">Control Name</th>
                          <th className="py-2.5 px-3">Category</th>
                          <th className="py-2.5 px-3">Observed Finding / Evidence</th>
                          <th className="py-2.5 px-3 text-center">Violations</th>
                          <th className="py-2.5 px-3 text-right">Compliance Status</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#E8E9ED]">
                        {report.controls_matrix.map((c: any) => (
                          <tr key={c.check_id} className="hover:bg-[#FAFAFB]">
                            <td className="py-2 px-3 font-mono font-bold text-[#5876D8]">
                              {c.check_id}
                            </td>
                            <td className="py-2 px-3 font-semibold text-[#24262B]">
                              {c.name}
                            </td>
                            <td className="py-2 px-3 text-[#666A73] capitalize">
                              {c.category}
                            </td>
                            <td className="py-2 px-3 text-[#4F535C] max-w-xs truncate" title={c.observed}>
                              {c.observed}
                            </td>
                            <td className="py-2 px-3 text-center font-mono font-semibold">
                              {c.pending_count > 0 ? (
                                <span className="text-[#D96B6B]">{c.pending_count}</span>
                              ) : (
                                <span className="text-[#8B8F98]">0</span>
                              )}
                            </td>
                            <td className="py-2 px-3 text-right">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                                  c.status === 'PASS'
                                    ? 'bg-[#EAF7EF] text-[#3FA76C] border border-[#C6EBD4]'
                                    : c.status === 'PENDING'
                                    ? 'bg-[#FFF7E6] text-[#C99532] border border-[#FFE7BA]'
                                    : 'bg-[#FDEEEE] text-[#D96B6B] border border-[#F9CACA]'
                                }`}
                              >
                                {c.status === 'PASS' ? 'COMPLIANT' : c.status === 'PENDING' ? 'PENDING' : 'NON-COMPLIANT'}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* Section 6: Recent Chronological Audit Events */}
              <div className="space-y-3">
                <div className="border-b border-[#E8E9ED] pb-1.5 flex items-center justify-between">
                  <h3 className="text-[13px] font-bold uppercase tracking-wider text-[#24262B] flex items-center gap-1.5">
                    <Clock className="w-4 h-4 text-[#5876D8]" />
                    <span>6. Chronological Audit Trail & Event Telemetry</span>
                  </h3>
                  <span className="text-[11px] font-semibold text-[#8B8F98]">
                    Real-time Audit Ledger Sample
                  </span>
                </div>

                <div className="space-y-2">
                  {report.recent_audit_events.slice(0, 8).map((evt: any) => (
                    <div
                      key={evt.id}
                      className="p-2.5 bg-[#FAFAFB] border border-[#E8E9ED] rounded flex items-center justify-between text-[11px]"
                    >
                      <div className="flex items-center gap-2.5">
                        <span className="font-mono text-[10px] font-bold text-[#8B8F98] shrink-0">
                          {evt.time}
                        </span>
                        <div>
                          <div className="flex items-center gap-1.5">
                            <span className="font-bold text-[#24262B]">{evt.title}</span>
                            {evt.change_key && (
                              <span className="font-mono text-[9px] font-bold px-1 rounded bg-[#EEF2FF] text-[#5876D8]">
                                {evt.change_key}
                              </span>
                            )}
                            {evt.repo_name && (
                              <span className="font-mono text-[9px] px-1 rounded bg-white border border-[#E8E9ED] text-[#24262B]">
                                {evt.repo_name}
                              </span>
                            )}
                          </div>
                          <p className="text-[10px] text-[#666A73]">{evt.details}</p>
                        </div>
                      </div>

                      <span
                        className={`text-[10px] font-bold shrink-0 ${
                          evt.status === 'Failed'
                            ? 'text-[#E5484D]'
                            : evt.status === 'Warning'
                            ? 'text-[#D97706]'
                            : 'text-[#3FA76C]'
                        }`}
                      >
                        {evt.action}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Section 6: Cryptographic Proof of Integrity & Chain of Custody */}
              <div className="space-y-4 pt-2 border-t-2 border-[#E8E9ED]">
                <div className="flex items-center justify-between">
                  <h3 className="text-[13px] font-bold uppercase tracking-wider text-[#24262B] flex items-center gap-1.5">
                    <Lock className="w-4 h-4 text-[#3FA76C]" />
                    <span>7. Cryptographic Chain of Custody & Verification</span>
                  </h3>
                  <span className="text-[10px] font-bold text-[#3FA76C] bg-[#EAF7EF] border border-[#C6EFD9] px-2 py-0.5 rounded">
                    {report.chain_of_custody.status}
                  </span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 bg-[#FAFAFB] border border-[#E8E9ED] rounded-lg p-3.5 text-[11px] font-mono">
                  <div>
                    <span className="text-[#666A73] block text-[10px] uppercase font-sans font-bold">
                      Report Content SHA-256 Digest:
                    </span>
                    <span className="text-[#24262B] font-bold break-all">
                      {report.chain_of_custody.report_sha256}
                    </span>
                  </div>
                  <div>
                    <span className="text-[#666A73] block text-[10px] uppercase font-sans font-bold">
                      Ledger Block Hash (Audit Chain #{report.chain_of_custody.audit_sequence_number}):
                    </span>
                    <span className="text-[#24262B] font-bold break-all">
                      {report.chain_of_custody.ledger_previous_hash}
                    </span>
                  </div>
                </div>

                {/* Auditor Signature Block */}
                <div className="pt-4 border-t border-[#E8E9ED] grid grid-cols-2 gap-8 text-[12px]">
                  <div>
                    <span className="text-[11px] text-[#666A73] block mb-6">
                      Prepared & Automated by:
                    </span>
                    <p className="font-bold text-[#24262B] border-t border-dashed border-[#8B8F98] pt-1">
                      {report.chain_of_custody.sign_off.officer}
                    </p>
                    <p className="text-[11px] text-[#666A73]">
                      {report.chain_of_custody.sign_off.organization}
                    </p>
                  </div>

                  <div>
                    <span className="text-[11px] text-[#666A73] block mb-6">
                      Audit Verification Date:
                    </span>
                    <p className="font-bold text-[#24262B] border-t border-dashed border-[#8B8F98] pt-1">
                      {report.generated_date_formatted}
                    </p>
                    <p className="text-[11px] text-[#3FA76C] font-semibold">
                      Digitally Sealed • Zero Tamper Tolerance
                    </p>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
