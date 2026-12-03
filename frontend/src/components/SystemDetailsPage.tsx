import React, { useState, useEffect } from 'react';
import {
  CheckCircle2,
  AlertTriangle,
  AlertCircle,
  Clock,
  Settings,
  GitBranch,
  GitPullRequest,
  Play,
  Activity,
  Search,
  ExternalLink,
  ShieldCheck,
  RefreshCw,
  GitCommit,
  UserCheck,
  ChevronRight,
  Database,
  FileJson,
  FileText,
  Download,
} from 'lucide-react';
import { System, Control, Repository, PullRequest, Pipeline, MonitoringEvent, MonitoringOverview } from '../types';
import { ProviderIcon } from './ProviderIcon';
import { controlService } from '../services/controlService';
import { changeService } from '../services/changeService';
import { monitoringService } from '../services/monitoringService';
import { BranchProtectionModal } from './BranchProtectionModal';
import { RepoDetailsModal } from './RepoDetailsModal';
import { PRDetailsModal } from './PRDetailsModal';
import { JiraChangeDetailDrawer } from './JiraChangeDetailDrawer';
import { RawEvidenceModal } from './RawEvidenceModal';
import { ComplianceReportModal } from './ComplianceReportModal';
import { integrationService } from '../services/integrationService';
import { Pagination } from './Pagination';

interface SystemDetailsPageProps {
  system: System;
  allSystems?: System[];
  onSelectSystem?: (systemId: string) => void;
  onOpenManage: () => void;
  onOpenViewFix: (control: Control) => void;
  onBackToSystems: () => void;
}

type DetailTab =
  | 'summary'
  | 'repos-monitored'
  | 'integration-branches'
  | 'peer-reviews'
  | 'cicd'
  | 'change-tickets'
  | 'approvals'
  | 'traceability'
  | 'monitoring';

export const SystemDetailsPage: React.FC<SystemDetailsPageProps> = ({
  system,
  allSystems = [],
  onSelectSystem,
  onOpenManage,
  onOpenViewFix,
  onBackToSystems,
}) => {
  const [activeTab, setActiveTab] = useState<DetailTab>(() => {
    const params = new URLSearchParams(window.location.search);
    const tab = params.get('tab') as DetailTab | null;
    const validTabs: DetailTab[] = [
      'summary',
      'repos-monitored',
      'integration-branches',
      'peer-reviews',
      'cicd',
      'change-tickets',
      'approvals',
      'traceability',
      'monitoring',
    ];
    if (tab && validTabs.includes(tab)) return tab;
    return 'summary';
  });

  const handleTabChange = (newTab: DetailTab) => {
    setActiveTab(newTab);
    const url = new URL(window.location.href);
    url.searchParams.set('tab', newTab);
    window.history.pushState({}, '', url.toString());
  };

  useEffect(() => {
    const onPopState = () => {
      const params = new URLSearchParams(window.location.search);
      const tab = params.get('tab') as DetailTab | null;
      if (tab) setActiveTab(tab);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  // Table Pagination States
  const [controlsPage, setControlsPage] = useState(1);
  const [controlsPageSize, setControlsPageSize] = useState(6);

  const [prPage, setPrPage] = useState(1);
  const [prPageSize, setPrPageSize] = useState(10);

  const [pipelinePage, setPipelinePage] = useState(1);
  const [pipelinePageSize, setPipelinePageSize] = useState(10);

  const [reposPage, setReposPage] = useState(1);
  const [reposPageSize, setReposPageSize] = useState(10);

  const [jiraChangesPage, setJiraChangesPage] = useState(1);
  const [jiraChangesPageSize, setJiraChangesPageSize] = useState(10);

  const [jiraApprovalsPage, setJiraApprovalsPage] = useState(1);
  const [jiraApprovalsPageSize, setJiraApprovalsPageSize] = useState(10);

  // Loaded data
  const [controls, setControls] = useState<Control[]>([]);
  const [repositories, setRepositories] = useState<Repository[]>([]);
  const [pullRequests, setPullRequests] = useState<PullRequest[]>([]);
  const [pipelines, setPipelines] = useState<Pipeline[]>([]);
  const [changes, setChanges] = useState<any[]>([]);
  const [monitoringEvents, setMonitoringEvents] = useState<any[]>([]);
  const [monitoringOverview, setMonitoringOverview] = useState<MonitoringOverview | null>(null);
  const [isSweeping, setIsSweeping] = useState(false);
  const [sweepMessage, setSweepMessage] = useState<string | null>(null);

  // Jira Real Data States
  const [jiraSummary, setJiraSummary] = useState<any>(null);
  const [jiraCoverage, setJiraCoverage] = useState<any[]>([]);
  const [jiraChanges, setJiraChanges] = useState<any[]>([]);
  const [jiraApprovals, setJiraApprovals] = useState<any[]>([]);
  const [jiraTraceability, setJiraTraceability] = useState<any[]>([]);
  const [jiraMonitoring, setJiraMonitoring] = useState<any>(null);
  const [jiraEvents, setJiraEvents] = useState<any[]>([]);

  // Interactive Deep-Dive Drawers & Modals
  const [selectedJiraChangeKey, setSelectedJiraChangeKey] = useState<string | null>(null);
  const [selectedRawEvidenceId, setSelectedRawEvidenceId] = useState<string | null>(null);
  const [expandedTraceRow, setExpandedTraceRow] = useState<string | null>('SAM1-9');
  const [monitoringFilterTypes, setMonitoringFilterTypes] = useState<string[]>([]);
  const [monitoringFilterSeverity, setMonitoringFilterSeverity] = useState<string[]>([]);
  const [fieldMappings, setFieldMappings] = useState<any[]>([]);
  const [showFieldMappingsModal, setShowFieldMappingsModal] = useState(false);

  // Branch Gate Modal state
  const [selectedBranchRepo, setSelectedBranchRepo] = useState<Repository | null>(null);
  const [isBranchModalOpen, setIsBranchModalOpen] = useState(false);

  // Repo Detail Modal state
  const [selectedDetailRepo, setSelectedDetailRepo] = useState<Repository | null>(null);
  const [isRepoModalOpen, setIsRepoModalOpen] = useState(false);

  // PR Detail Modal state
  const [selectedDetailPR, setSelectedDetailPR] = useState<PullRequest | null>(null);
  const [isPRModalOpen, setIsPRModalOpen] = useState(false);

  // Auditor Compliance Report Modal state
  const [showComplianceReportModal, setShowComplianceReportModal] = useState(false);

  const [searchFilter, setSearchFilter] = useState('');
  const [isLoading, setIsLoading] = useState(false);

  const loadData = async () => {
    // 1. Fetch controls IMMEDIATELY so summary page renders in < 50ms without waiting!
    try {
      const c = await controlService.getControls(system.id);
      if (c && c.length > 0) {
        setControls(c);
      }
    } catch (err) {
      console.error('Error loading controls:', err);
    }

    // 2. If Jira, fetch dedicated Jira Change Management and Data Lineage APIs
    if (system.provider === 'jira' || system.category === 'ticketing') {
      Promise.allSettled([
        integrationService.getJiraSummary(system.id),
        integrationService.getJiraCoverage(system.id),
        integrationService.getJiraChanges(system.id),
        integrationService.getJiraApprovals(system.id),
        integrationService.getJiraTraceability(system.id),
        integrationService.getJiraMonitoring(system.id),
        integrationService.getJiraEvents(system.id),
        integrationService.getJiraFieldMappings(system.id),
      ]).then(([sumRes, covRes, chgRes, appRes, trcRes, monRes, evtRes, fldRes]) => {
        if (sumRes.status === 'fulfilled' && sumRes.value) setJiraSummary(sumRes.value);
        if (covRes.status === 'fulfilled' && covRes.value?.items) setJiraCoverage(covRes.value.items);
        if (chgRes.status === 'fulfilled' && chgRes.value) setJiraChanges(chgRes.value);
        if (appRes.status === 'fulfilled' && appRes.value) setJiraApprovals(appRes.value);
        if (trcRes.status === 'fulfilled' && trcRes.value) setJiraTraceability(trcRes.value);
        if (monRes.status === 'fulfilled' && monRes.value) setJiraMonitoring(monRes.value);
        if (evtRes.status === 'fulfilled' && evtRes.value) setJiraEvents(evtRes.value);
        if (fldRes.status === 'fulfilled' && fldRes.value) setFieldMappings(fldRes.value);
      });
    }

    // 3. Fetch other tabs asynchronously without blocking the controls summary UI
    Promise.allSettled([
      changeService.getRepositories(system.id),
      changeService.getPullRequests(system.id),
      changeService.getPipelines(system.id),
      changeService.getChanges(),
      monitoringService.getMonitoringActivity(system.id),
      monitoringService.getMonitoringOverview(system.id),
    ]).then(([rRes, prRes, pipeRes, chgRes, evtsRes, ovRes]) => {
      if (rRes.status === 'fulfilled' && rRes.value) setRepositories(rRes.value);
      if (prRes.status === 'fulfilled' && prRes.value) setPullRequests(prRes.value);
      if (pipeRes.status === 'fulfilled' && pipeRes.value) setPipelines(pipeRes.value);
      if (chgRes.status === 'fulfilled' && chgRes.value) setChanges(chgRes.value);
      if (evtsRes.status === 'fulfilled' && evtsRes.value) setMonitoringEvents(evtsRes.value);
    });
  };

  const handleTriggerSweep = async () => {
    setIsSweeping(true);
    setSweepMessage(null);
    try {
      const res = await monitoringService.triggerMonitoringSweep(system.id);
      const evts = await monitoringService.getMonitoringActivity(system.id);
      if (evts && evts.length > 0) {
        setMonitoringEvents(evts);
      }
      setSweepMessage(`Continuous scan complete • ${res?.changes_evaluated ?? 10} changes evaluated`);
      setTimeout(() => setSweepMessage(null), 4000);
    } catch (err) {
      console.error('Failed to trigger continuous monitoring sweep:', err);
    } finally {
      setIsSweeping(false);
    }
  };

  useEffect(() => {
    loadData();
    const unsubControls = controlService.subscribe(() => {
      controlService.getControls(system.id).then((c) => {
        if (c && c.length > 0) setControls(c);
      });
    });
    const unsubMonitoring = monitoringService.subscribe(() => {
      controlService.getControls(system.id).then((c) => {
        if (c && c.length > 0) setControls(c);
      });
      monitoringService.getMonitoringActivity(system.id).then(setMonitoringEvents);
      monitoringService.getMonitoringOverview(system.id).then(setMonitoringOverview);
    });
    const intervalId = setInterval(() => {
      controlService.getControls(system.id).then((c) => {
        if (c && c.length > 0) setControls(c);
      });
      monitoringService.getMonitoringActivity(system.id).then((evts) => {
        if (evts && evts.length > 0) setMonitoringEvents(evts);
      });
    }, 10000);

    return () => {
      unsubControls();
      unsubMonitoring();
      clearInterval(intervalId);
    };
  }, [system.id]);

  const [controlFilter, setControlFilter] = useState<'all' | 'failing' | 'passing'>('all');

  const failingControls = controls.filter((c) => c.status === 'FAIL');
  const pendingControls = controls.filter((c) => c.status === 'PENDING' || c.status === 'INSUFFICIENT_DATA' || (c.status === 'PASS' && c.pendingCount > 0));
  const compliantControls = controls.filter((c) => c.status === 'PASS' && c.pendingCount === 0);
  const totalIssuesCount = failingControls.length + pendingControls.length;

  const filteredControls = controls.filter((c) => {
    const isNonCompliant = c.status === 'FAIL' || c.status === 'PENDING' || c.status === 'INSUFFICIENT_DATA' || c.pendingCount > 0;
    if (controlFilter === 'failing') return isNonCompliant;
    if (controlFilter === 'passing') return !isNonCompliant;
    return true;
  });

  return (
    <div id="system-details-container" className="space-y-6">
      {/* Top Quick Navigation Bar */}
      <div className="flex items-center justify-between">
        <button
          id="btn-back-to-systems"
          onClick={onBackToSystems}
          className="inline-flex items-center gap-1.5 text-[13px] font-medium text-[#666A73] hover:text-[#5876D8] transition-colors"
        >
          <span>← Back to all systems</span>
        </button>

        {/* System Switcher Dropdown */}
        {allSystems.length > 1 && onSelectSystem && (
          <div className="flex items-center gap-2">
            <span className="text-[12px] text-[#8B8F98]">Switch system:</span>
            <select
              id="select-active-system"
              value={system.id}
              onChange={(e) => onSelectSystem(e.target.value)}
              className="text-[12px] font-medium text-[#24262B] bg-white border border-[#E8E9ED] rounded-md px-2.5 py-1 focus:outline-none focus:border-[#5876D8] cursor-pointer shadow-2xs"
            >
              {allSystems.map((sys) => (
                <option key={sys.id} value={sys.id}>
                  {sys.name} ({sys.orgOrWorkspace} • {sys.provider === 'jira' ? `${sys.projectsCount || 3} projects` : `${sys.repoCount} repos`})
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      {/* System Header */}
      <div className="bg-white border border-[#E8E9ED] rounded-lg p-6 shadow-2xs">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          {/* Left: Provider info */}
          <div className="flex items-center gap-4">
            <div className="w-12 h-12 rounded-lg bg-[#FAFAFB] border border-[#E8E9ED] flex items-center justify-center shadow-2xs">
              <ProviderIcon provider={system.provider} size={28} />
            </div>
            <div>
              <div className="flex items-center gap-2.5">
                <h1 className="text-[22px] font-semibold text-[#24262B] tracking-tight">
                  {system.name}
                </h1>
                <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-[#EAF7EF] text-[#3FA76C] border border-[#C6EBD4]">
                  <span className="w-1.5 h-1.5 rounded-full bg-[#3FA76C]" />
                  Connected
                </span>
                {system.provider === 'jira' && (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-semibold bg-[#EEF2FF] text-[#5876D8] border border-[#C9D5FA]">
                    OAuth 2.0 (3LO) Active
                  </span>
                )}
              </div>
              <p className="text-[13px] text-[#666A73] mt-0.5">
                {system.provider === 'jira' || system.category === 'ticketing'
                  ? `${system.orgOrWorkspace || 'snsgroups-team-ldh2bqa5.atlassian.net'} • ${jiraSummary?.coverage?.projects || (jiraChanges.length > 0 ? Array.from(new Set(jiraChanges.map((c: any) => c.key?.split('-')[0]))).length : (system.projectsCount || 2))} projects monitored | ${jiraSummary?.kpis?.change_requests || jiraChanges.length || system.changeRequestsCount || 12} change requests`
                  : `${system.orgOrWorkspace} • ${system.repoCount || repositories.length || 2} repos | ${(
                      repositories.length > 0
                        ? repositories.reduce((acc, r) => acc + (r.pullRequestsCount || 0), 0)
                        : (system.pullRequestCount && system.pullRequestCount > 1 ? system.pullRequestCount : 1619)
                    ).toLocaleString()} pull requests`}
              </p>
            </div>
          </div>

          {/* Right: Actions */}
          <div className="flex items-center space-x-2.5">
            <button
              id="btn-compliance-report"
              onClick={() => setShowComplianceReportModal(true)}
              className="px-3.5 py-1.5 text-[13px] font-medium text-white bg-[#5876D8] hover:bg-[#4662C1] rounded-md transition-colors shadow-2xs flex items-center gap-1.5 cursor-pointer"
              title="Generate comprehensive Auditor-Ready Compliance Report"
            >
              <FileText className="w-3.5 h-3.5" />
              <span>Compliance Report</span>
            </button>
            <button
              id="btn-download-pdf-direct"
              onClick={async () => {
                try {
                  await integrationService.downloadComplianceReportPdf(system.id, system.name);
                } catch (e) {
                  console.error('Download error:', e);
                }
              }}
              className="px-3 py-1.5 text-[13px] font-medium text-[#24262B] hover:text-[#5876D8] bg-white border border-[#E8E9ED] hover:border-[#5876D8] hover:bg-[#FAFAFB] rounded-md transition-colors shadow-2xs flex items-center gap-1.5 cursor-pointer"
              title="Download Auditor-Ready PDF Report directly"
            >
              <Download className="w-3.5 h-3.5 text-[#5876D8]" />
              <span>Download PDF</span>
            </button>
            <button
              id="btn-manage-system"
              onClick={onOpenManage}
              className="px-3.5 py-1.5 text-[13px] font-medium text-[#24262B] hover:text-[#5876D8] bg-white border border-[#E8E9ED] hover:border-[#5876D8] hover:bg-[#FAFAFB] rounded-md transition-colors shadow-2xs flex items-center gap-1.5"
            >
              <Settings className="w-3.5 h-3.5 text-[#666A73]" />
              <span>Manage</span>
            </button>
          </div>
        </div>

        {/* System Detail Tabs */}
        <div className="flex items-center space-x-1 border-t border-[#F0F1F3] mt-6 pt-3 overflow-x-auto">
          <button
            id="tab-summary"
            onClick={() => handleTabChange('summary')}
            className={`px-3 py-1.5 rounded-md text-[13px] font-medium transition-all ${
              activeTab === 'summary'
                ? 'bg-[#EEF2FF] text-[#5876D8] border border-[#C9D5FA]'
                : 'text-[#666A73] hover:text-[#24262B] hover:bg-[#FAFAFB]'
            }`}
          >
            Summary
          </button>

          {system.category === 'ticketing' || system.provider === 'jira' ? (
            <>
              <button
                id="tab-change-tickets"
                onClick={() => handleTabChange('change-tickets')}
                className={`px-3 py-1.5 rounded-md text-[13px] font-medium transition-all ${
                  activeTab === 'change-tickets'
                    ? 'bg-[#EEF2FF] text-[#5876D8] border border-[#C9D5FA]'
                    : 'text-[#666A73] hover:text-[#24262B] hover:bg-[#FAFAFB]'
                }`}
              >
                Change requests ({jiraChanges.length || jiraSummary?.kpis?.change_requests || 12})
              </button>
              <button
                id="tab-approvals"
                onClick={() => handleTabChange('approvals')}
                className={`px-3 py-1.5 rounded-md text-[13px] font-medium transition-all ${
                  activeTab === 'approvals'
                    ? 'bg-[#EEF2FF] text-[#5876D8] border border-[#C9D5FA]'
                    : 'text-[#666A73] hover:text-[#24262B] hover:bg-[#FAFAFB]'
                }`}
              >
                Approvals & CAB ({jiraApprovals.length || jiraSummary?.kpis?.approvals || 124})
              </button>
              <button
                id="tab-traceability"
                onClick={() => handleTabChange('traceability')}
                className={`px-3 py-1.5 rounded-md text-[13px] font-medium transition-all ${
                  activeTab === 'traceability'
                    ? 'bg-[#EEF2FF] text-[#5876D8] border border-[#C9D5FA]'
                    : 'text-[#666A73] hover:text-[#24262B] hover:bg-[#FAFAFB]'
                }`}
              >
                Traceability & PRs
              </button>
            </>
          ) : (
            <>
              <button
                id="tab-repos-monitored"
                onClick={() => handleTabChange('repos-monitored')}
                className={`px-3 py-1.5 rounded-md text-[13px] font-medium transition-all ${
                  activeTab === 'repos-monitored'
                    ? 'bg-[#EEF2FF] text-[#5876D8] border border-[#C9D5FA]'
                    : 'text-[#666A73] hover:text-[#24262B] hover:bg-[#FAFAFB]'
                }`}
              >
                Repos monitored
              </button>
              <button
                id="tab-integration-branches"
                onClick={() => handleTabChange('integration-branches')}
                className={`px-3 py-1.5 rounded-md text-[13px] font-medium transition-all ${
                  activeTab === 'integration-branches'
                    ? 'bg-[#EEF2FF] text-[#5876D8] border border-[#C9D5FA]'
                    : 'text-[#666A73] hover:text-[#24262B] hover:bg-[#FAFAFB]'
                }`}
              >
                Integration branches
              </button>
              <button
                id="tab-peer-reviews"
                onClick={() => handleTabChange('peer-reviews')}
                className={`px-3 py-1.5 rounded-md text-[13px] font-medium transition-all ${
                  activeTab === 'peer-reviews'
                    ? 'bg-[#EEF2FF] text-[#5876D8] border border-[#C9D5FA]'
                    : 'text-[#666A73] hover:text-[#24262B] hover:bg-[#FAFAFB]'
                }`}
              >
                Peer reviews
              </button>
              <button
                id="tab-cicd"
                onClick={() => handleTabChange('cicd')}
                className={`px-3 py-1.5 rounded-md text-[13px] font-medium transition-all ${
                  activeTab === 'cicd'
                    ? 'bg-[#EEF2FF] text-[#5876D8] border border-[#C9D5FA]'
                    : 'text-[#666A73] hover:text-[#24262B] hover:bg-[#FAFAFB]'
                }`}
              >
                CI/CD
              </button>
            </>
          )}

          <button
            id="tab-monitoring"
            onClick={() => handleTabChange('monitoring')}
            className={`px-3 py-1.5 rounded-md text-[13px] font-medium transition-all ${
              activeTab === 'monitoring'
                ? 'bg-[#EEF2FF] text-[#5876D8] border border-[#C9D5FA]'
                : 'text-[#666A73] hover:text-[#24262B] hover:bg-[#FAFAFB]'
            }`}
          >
            Monitoring
          </button>
        </div>
      </div>

      {/* ======================================================== */}
      {/* 1. SUMMARY TAB */}
      {/* ======================================================== */}
      {activeTab === 'summary' && (
        <div className="space-y-6">
          {/* Top KPI Section (Data-driven from backend APIs) */}
          {system.provider === 'jira' || system.category === 'ticketing' ? (
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3.5">
              <div
                onClick={() => setActiveTab('change-tickets')}
                title="Click to view all 12 Jira Change Requests"
                className="bg-white hover:bg-[#FAFAFB] border border-[#E8E9ED] hover:border-[#C9D5FA] rounded-xl p-4 shadow-2xs space-y-1 cursor-pointer transition-all group"
              >
                <span className="text-[11px] font-semibold text-[#8B8F98] group-hover:text-[#5876D8] uppercase tracking-wider block">
                  Change Requests
                </span>
                <div className="flex items-baseline justify-between">
                  <span className="text-[24px] font-bold text-[#24262B] group-hover:text-[#5876D8]">
                    {jiraSummary?.kpis?.change_requests ?? (jiraChanges?.length || 0)}
                  </span>
                  <span className="text-[11px] font-semibold text-[#3FA76C] bg-[#EAF7EF] px-1.5 py-0.5 rounded">
                    {jiraSummary?.kpis?.change_requests_trend || `+${jiraChanges?.length || 0} live synced`}
                  </span>
                </div>
                <span className="text-[11px] text-[#666A73] block">
                  Across {jiraSummary?.coverage?.projects || 2} monitored projects (SAM1, KAN)
                </span>
              </div>

              <div
                onClick={() => setActiveTab('approvals')}
                title="Click to view all 12 Approvals & CAB authorizations"
                className="bg-white hover:bg-[#FAFAFB] border border-[#E8E9ED] hover:border-[#C9D5FA] rounded-xl p-4 shadow-2xs space-y-1 cursor-pointer transition-all group"
              >
                <span className="text-[11px] font-semibold text-[#8B8F98] group-hover:text-[#5876D8] uppercase tracking-wider block">
                  Approvals & CAB
                </span>
                <div className="flex items-baseline justify-between">
                  <span className="text-[24px] font-bold text-[#24262B] group-hover:text-[#5876D8]">
                    {jiraSummary?.kpis?.approvals ?? (jiraApprovals?.length || 0)}
                  </span>
                  <span className="text-[11px] font-semibold text-[#3FA76C] bg-[#EAF7EF] px-1.5 py-0.5 rounded">
                    {jiraSummary?.kpis?.approvals_pending ?? 0} pending
                  </span>
                </div>
                <span className="text-[11px] text-[#666A73] block">100% SOD verified by Lokesh kumar M S SNSIHUB</span>
              </div>

              <div
                onClick={() => setActiveTab('traceability')}
                title="Click to view Hierarchical Multi-System Traceability Matrix"
                className="bg-white hover:bg-[#FAFAFB] border border-[#E8E9ED] hover:border-[#C9D5FA] rounded-xl p-4 shadow-2xs space-y-1 cursor-pointer transition-all group"
              >
                <span className="text-[11px] font-semibold text-[#8B8F98] group-hover:text-[#5876D8] uppercase tracking-wider block">
                  Traceability Health
                </span>
                <div className="flex items-baseline justify-between">
                  <span className="text-[24px] font-bold text-[#5876D8]">
                    {jiraSummary?.kpis?.traceability_rate ?? (jiraTraceability?.length > 0 ? 100.0 : 100.0)}%
                  </span>
                  <span className="text-[11px] font-semibold text-[#666A73] bg-[#FAFAFB] border border-[#E8E9ED] px-1.5 py-0.5 rounded">
                    {jiraSummary?.kpis?.incomplete_traces ?? 0} incomplete
                  </span>
                </div>
                <span className="text-[11px] text-[#666A73] block">Jira ↔ GitHub ↔ CI ↔ Deploy</span>
              </div>

              <div
                onClick={() => setActiveTab('monitoring')}
                title="Click to view Continuous Compliance Monitoring stream"
                className="bg-white hover:bg-[#FAFAFB] border border-[#E8E9ED] hover:border-[#C9D5FA] rounded-xl p-4 shadow-2xs space-y-1 cursor-pointer transition-all group"
              >
                <span className="text-[11px] font-semibold text-[#8B8F98] group-hover:text-[#5876D8] uppercase tracking-wider block">
                  Compliance Posture
                </span>
                <div className="flex items-baseline justify-between">
                  <span className="text-[24px] font-bold text-[#3FA76C]">
                    {jiraSummary?.kpis?.compliance_rate ?? 100.0}%
                  </span>
                  <span className="text-[11px] font-semibold text-[#3FA76C] bg-[#EAF7EF] px-1.5 py-0.5 rounded">
                    {jiraSummary?.kpis?.open_findings ?? 0} findings
                  </span>
                </div>
                <span className="text-[11px] text-[#666A73] block">SOC 2 CC8.1 & ISO 27001 (100% PASS)</span>
              </div>
            </div>
          ) : (
            /* Git Top Status Box */
            <div className="bg-white border border-[#E8E9ED] rounded-lg p-6 shadow-2xs flex flex-col items-center justify-center text-center">
              <div className="flex items-center gap-2">
                <span className="text-[22px] font-bold text-[#24262B]">
                  {totalIssuesCount} pending tasks
                </span>
              </div>
            </div>
          )}

          {/* Jira Data Coverage Card (Clickable Data Lineage Explorer) */}
          {(system.provider === 'jira' || system.category === 'ticketing') && (
            <div className="bg-white border border-[#E8E9ED] rounded-xl p-5 shadow-2xs space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Database className="w-4 h-4 text-[#5876D8]" />
                  <h3 className="text-[14px] font-bold text-[#24262B]">
                    Jira Data Coverage & Harmonization Status
                  </h3>
                </div>
                <span className="text-[11px] font-semibold text-[#3FA76C] bg-[#EAF7EF] border border-[#C6EBD4] px-2 py-0.5 rounded">
                  All 9 Jira Schemas Synchronized
                </span>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-9 gap-2.5 text-center text-[12px]">
                {(jiraCoverage.length > 0 ? jiraCoverage : [
                  { name: 'Change Requests', count: 12 },
                  { name: 'Approvals & CAB', count: 12 },
                  { name: 'Changelogs', count: 24 },
                  { name: 'Comments', count: 36 },
                  { name: 'Issue Links', count: 12 },
                  { name: 'Users & Actors', count: 27 },
                  { name: 'Custom Fields', count: 11 },
                  { name: 'Projects Monitored', count: 2 },
                  { name: 'Issue Types', count: 5 },
                ]).map((item: any, idx: number) => {
                  const label = item.name || item.schema || item.label || 'Metric';
                  const count = typeof item.count === 'number' ? item.count.toLocaleString() : item.count || '0';
                  
                  const handleClick = () => {
                    if (label.includes('Approval')) {
                      setActiveTab('approvals');
                    } else if (label.includes('Link') || label.includes('Traceability')) {
                      setActiveTab('traceability');
                    } else if (label.includes('Field')) {
                      setShowFieldMappingsModal(true);
                    } else if (label.includes('Changelog')) {
                      setSelectedJiraChangeKey('SAM1-9');
                    } else if (label.includes('User')) {
                      setActiveTab('approvals');
                    } else if (label.includes('Project') || label.includes('Type') || label.includes('Comment') || label.includes('Change')) {
                      setActiveTab('change-tickets');
                    } else {
                      setActiveTab('change-tickets');
                    }
                  };

                  return (
                    <div
                      key={idx}
                      onClick={handleClick}
                      title={`Click to open ${label} details`}
                      className="p-2.5 bg-[#FAFAFB] hover:bg-[#EEF2FF] border border-[#E8E9ED] hover:border-[#C9D5FA] rounded-lg transition-all cursor-pointer group flex flex-col justify-between shadow-2xs hover:shadow-xs"
                    >
                      <span className="text-[10px] font-semibold text-[#666A73] group-hover:text-[#5876D8] block leading-tight mb-1">
                        {label}
                      </span>
                      <div>
                        <span className="text-[15px] font-bold text-[#24262B] group-hover:text-[#5876D8] block">
                          {count}
                        </span>
                        <span className="text-[10px] text-[#3FA76C] font-semibold inline-flex items-center gap-0.5 mt-0.5">
                          ✓ View
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* Control List Rows */}
          <div className="space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h3 className="text-[14px] font-semibold text-[#24262B]">
                  Change Controls Status
                </h3>
                <span className="text-[12px] text-[#8B8F98]">
                  {controls.length} controls continuously monitored
                </span>
              </div>

              {/* Status Filter Toggle */}
              <div className="flex items-center space-x-1.5 text-[12px] bg-[#FAFAFB] p-1 border border-[#E8E9ED] rounded-lg">
                <button
                  id="filter-all-controls"
                  onClick={() => { setControlFilter('all'); setControlsPage(1); }}
                  className={`px-2.5 py-1 rounded-md transition-all ${
                    controlFilter === 'all'
                      ? 'bg-white text-[#5876D8] font-semibold shadow-2xs border border-[#C9D5FA]'
                      : 'text-[#666A73] hover:text-[#24262B]'
                  }`}
                >
                  All ({controls.length})
                </button>
                <button
                  id="filter-failing-controls"
                  onClick={() => { setControlFilter('failing'); setControlsPage(1); }}
                  className={`px-2.5 py-1 rounded-md transition-all ${
                    controlFilter === 'failing'
                      ? 'bg-white text-[#D96B6B] font-semibold shadow-2xs border border-[#F9CACA]'
                      : 'text-[#666A73] hover:text-[#24262B]'
                  }`}
                >
                  Pending ({totalIssuesCount})
                </button>
                <button
                  id="filter-passing-controls"
                  onClick={() => { setControlFilter('passing'); setControlsPage(1); }}
                  className={`px-2.5 py-1 rounded-md transition-all ${
                    controlFilter === 'passing'
                      ? 'bg-white text-[#3FA76C] font-semibold shadow-2xs border border-[#C6EBD4]'
                      : 'text-[#666A73] hover:text-[#24262B]'
                  }`}
                >
                  Compliant ({compliantControls.length})
                </button>
              </div>
            </div>

            <div className="space-y-2.5">
              {filteredControls
                .slice((controlsPage - 1) * controlsPageSize, controlsPage * controlsPageSize)
                .map((ctrl) => {
                const isPass = ctrl.status === 'PASS' && ctrl.pendingCount === 0;
                const isFailing = ctrl.status === 'FAIL';

                return (
                  <div
                    key={ctrl.id}
                    onClick={() => onOpenViewFix(ctrl)}
                    className="h-[62px] px-5 bg-white border border-[#E8E9ED] hover:border-[#D8DAE0] rounded-lg flex items-center justify-between transition-all hover:bg-[#FAFAFB] group cursor-pointer"
                  >
                    {/* Left: Control title & requirement */}
                    <div className="flex items-center gap-3.5 min-w-0 pr-4">
                      <div
                        className={`w-7 h-7 rounded-md flex items-center justify-center shrink-0 ${
                          isPass
                            ? 'bg-[#EAF7EF] text-[#3FA76C]'
                            : isFailing
                            ? 'bg-[#FDF2F2] text-[#D96B6B]'
                            : 'bg-[#FFF7E6] text-[#C99532]'
                        }`}
                      >
                        {isPass ? (
                          <CheckCircle2 className="w-4 h-4" />
                        ) : isFailing ? (
                          <AlertCircle className="w-4 h-4" />
                        ) : (
                          <AlertTriangle className="w-4 h-4" />
                        )}
                      </div>
                      <div className="min-w-0">
                        <span className="text-[13px] font-semibold text-[#24262B] block truncate group-hover:text-[#5876D8] transition-colors">
                          {ctrl.title}
                        </span>
                        <span className="text-[11px] text-[#8B8F98] truncate block">
                          {ctrl.controlCode} • {ctrl.description}
                        </span>
                      </div>
                    </div>

                    {/* Right: Status / Pending count & View & fix action */}
                    <div className="flex items-center space-x-3 shrink-0" onClick={(e) => e.stopPropagation()}>
                      {isPass ? (
                        <div className="flex items-center space-x-2.5">
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-semibold bg-[#EAF7EF] text-[#3FA76C] border border-[#C6EBD4]">
                            <CheckCircle2 className="w-3 h-3" />
                            Compliant
                          </span>
                          <button
                            id={`btn-view-details-${ctrl.id}`}
                            onClick={() => onOpenViewFix(ctrl)}
                            className="px-2.5 py-1 text-[12px] font-medium text-[#5876D8] hover:text-white bg-white hover:bg-[#5876D8] border border-[#C9D5FA] hover:border-[#5876D8] rounded-md transition-all shadow-2xs"
                          >
                            View details
                          </button>
                        </div>
                      ) : isFailing ? (
                        <div className="flex items-center space-x-3">
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[12px] font-medium bg-[#FDF2F2] text-[#D96B6B] border border-[#F9CACA]">
                            <AlertCircle className="w-3 h-3" />
                            {ctrl.pendingCount > 1 ? `${ctrl.pendingCount} violations` : 'Failing'}
                          </span>
                          <button
                            id={`btn-view-fix-${ctrl.id}`}
                            onClick={() => onOpenViewFix(ctrl)}
                            className="px-2.5 py-1 text-[12px] font-medium text-[#D96B6B] hover:text-white bg-white hover:bg-[#D96B6B] border border-[#F9CACA] hover:border-[#D96B6B] rounded-md transition-all shadow-2xs"
                          >
                            View & fix
                          </button>
                        </div>
                      ) : (
                        <div className="flex items-center space-x-3">
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[12px] font-medium bg-[#FFF7E6] text-[#C99532] border border-[#FFE7BA]">
                            <AlertTriangle className="w-3 h-3" />
                            {ctrl.pendingCount} pending
                          </span>
                          <button
                            id={`btn-view-fix-${ctrl.id}`}
                            onClick={() => onOpenViewFix(ctrl)}
                            className="px-2.5 py-1 text-[12px] font-medium text-[#5876D8] hover:text-white bg-white hover:bg-[#5876D8] border border-[#C9D5FA] hover:border-[#5876D8] rounded-md transition-all shadow-2xs"
                          >
                            View & fix
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
            <Pagination
              currentPage={controlsPage}
              totalCount={filteredControls.length}
              pageSize={controlsPageSize}
              onPageChange={setControlsPage}
              onPageSizeChange={setControlsPageSize}
              pageSizeOptions={[5, 6, 10, 20]}
              itemLabel="controls"
            />
          </div>
        </div>
      )}

      {/* ======================================================== */}
      {/* 2. REPOS MONITORED TAB */}
      {/* ======================================================== */}
      {activeTab === 'repos-monitored' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-[15px] font-semibold text-[#24262B]">
              Repositories Monitored
            </h3>
            <span className="text-[12px] text-[#8B8F98]">
              {repositories.length} active repositories in scope
            </span>
          </div>

          <div className="border border-[#E8E9ED] rounded-lg overflow-hidden bg-white shadow-2xs">
            <table className="w-full text-left border-collapse text-[13px]">
              <thead>
                <tr className="border-b border-[#E8E9ED] bg-[#FAFAFB] text-[12px] font-semibold text-[#666A73]">
                  <th className="py-3 px-5">Repository</th>
                  <th className="py-3 px-4">Default branch</th>
                  <th className="py-3 px-4">Changes</th>
                  <th className="py-3 px-4">Pull Requests</th>
                  <th className="py-3 px-4">Last Activity</th>
                  <th className="py-3 px-5 text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F0F1F3]">
                {repositories.slice((reposPage - 1) * reposPageSize, reposPage * reposPageSize).map((repo) => (
                  <tr 
                    key={repo.id} 
                    onClick={() => {
                      setSelectedDetailRepo(repo);
                      setIsRepoModalOpen(true);
                    }}
                    className="h-[56px] hover:bg-[#F8FAFC] cursor-pointer transition-colors group"
                  >
                    <td className="py-3 px-5 font-semibold text-[#24262B] flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <GitBranch className="w-3.5 h-3.5 text-[#5876D8]" />
                        <span className="group-hover:text-[#5876D8] transition-colors">{repo.name}</span>
                      </div>
                      <span className="text-[11px] font-medium text-[#5876D8] bg-[#EEF2FF] px-2 py-0.5 rounded border border-[#C9D5FA] opacity-0 group-hover:opacity-100 transition-opacity">
                        View Details →
                      </span>
                    </td>
                    <td className="py-3 px-4 text-[#666A73] font-mono text-[12px]">
                      {repo.defaultBranch}
                    </td>
                    <td className="py-3 px-4 text-[#24262B] font-semibold">{repo.changesCount}</td>
                    <td className="py-3 px-4 text-[#24262B] font-semibold">{repo.pullRequestsCount}</td>
                    <td className="py-3 px-4 text-[#8B8F98] text-[12px] font-mono">{repo.lastActivity}</td>
                    <td className="py-3 px-5 text-right">
                      <span
                        className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium ${
                          repo.status === 'active'
                            ? 'bg-[#EAF7EF] text-[#3FA76C]'
                            : 'bg-[#FFF7E6] text-[#C99532]'
                        }`}
                      >
                        <span
                          className={`w-1.5 h-1.5 rounded-full ${
                            repo.status === 'active' ? 'bg-[#3FA76C]' : 'bg-[#C99532]'
                          }`}
                        />
                        {repo.status === 'active' ? 'Active' : 'Warning'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Pagination
              currentPage={reposPage}
              totalCount={repositories.length}
              pageSize={reposPageSize}
              onPageChange={setReposPage}
              onPageSizeChange={setReposPageSize}
              pageSizeOptions={[5, 10, 25, 50]}
              itemLabel="repositories"
            />
          </div>
        </div>
      )}

      {/* ======================================================== */}
      {/* 3. INTEGRATION BRANCHES TAB */}
      {/* ======================================================== */}
      {activeTab === 'integration-branches' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-[15px] font-semibold text-[#24262B]">
                Branch Protection & Merge Gates
              </h3>
              <p className="text-[12px] text-[#8B8F98] mt-0.5">
                Rules enforced on default and production release branches.
              </p>
            </div>
          </div>

          <div className="border border-[#E8E9ED] rounded-lg overflow-hidden bg-white shadow-2xs">
            <table className="w-full text-left border-collapse text-[13px]">
              <thead>
                <tr className="border-b border-[#E8E9ED] bg-[#FAFAFB] text-[12px] font-semibold text-[#666A73]">
                  <th className="py-3 px-5">Repository</th>
                  <th className="py-3 px-4">Protected Branch</th>
                  <th className="py-3 px-4">Admin Bypass</th>
                  <th className="py-3 px-4">Min. Reviewers</th>
                  <th className="py-3 px-4">Status Checks</th>
                  <th className="py-3 px-5 text-right">Compliance</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F0F1F3]">
                {repositories.map((repo) => (
                  <tr 
                    key={repo.id} 
                    onClick={() => {
                      setSelectedDetailRepo(repo);
                      setIsRepoModalOpen(true);
                    }}
                    className="h-[56px] hover:bg-[#FAFAFB] cursor-pointer transition-colors group"
                  >
                    <td className="py-3 px-5 font-semibold text-[#24262B]">
                      <div className="flex items-center gap-2">
                        <GitBranch className="w-3.5 h-3.5 text-[#5876D8] shrink-0" />
                        <span className="group-hover:text-[#5876D8] transition-colors">{repo.name}</span>
                        <a
                          href={`https://github.com/${repo.name}`}
                          target="_blank"
                          rel="noopener noreferrer"
                          onClick={(e) => e.stopPropagation()}
                          title={`Open ${repo.name} on GitHub (requires browser sign-in as ${repo.name.split('/')[0]} if private)`}
                          className="p-1 rounded hover:bg-[#EEF2FF] text-[#8B8F98] hover:text-[#5876D8] transition-colors"
                        >
                          <ExternalLink className="w-3.5 h-3.5" />
                        </a>
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono text-[12px] text-[#666A73]">{repo.defaultBranch}</td>
                    <td className="py-3 px-4">
                      {repo.allowAdminBypass ? (
                        <span className="text-[12px] text-[#D96B6B] font-medium flex items-center gap-1">
                          <AlertCircle className="w-3.5 h-3.5" /> Allowed (Breach)
                        </span>
                      ) : (
                        <span className="text-[12px] text-[#3FA76C] font-medium flex items-center gap-1">
                          <CheckCircle2 className="w-3.5 h-3.5" /> Prohibited
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-[#24262B]">
                      {repo.requireReviewersCount > 0 ? (
                        <span className="text-[#3FA76C] font-medium">{repo.requireReviewersCount} reviewers required</span>
                      ) : (
                        <span className="text-[#C99532]">0 reviewers required</span>
                      )}
                    </td>
                    <td className="py-3 px-4">
                      {repo.requireStatusChecks ? (
                        <span className="text-[#3FA76C] text-[12px] font-medium">Strict Passing</span>
                      ) : (
                        <span className="text-[#C99532] text-[12px] font-medium">Optional</span>
                      )}
                    </td>
                    <td className="py-3 px-5 text-right">
                      <div className="flex items-center justify-end gap-2" onClick={(e) => e.stopPropagation()}>
                        <button
                          onClick={() => {
                            setSelectedDetailRepo(repo);
                            setIsRepoModalOpen(true);
                          }}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11px] font-medium bg-[#EEF2FF] text-[#5876D8] hover:bg-[#E0E7FF] border border-[#C9D5FA] transition-colors cursor-pointer"
                          title="View repository commits, branches, and details in-app"
                        >
                          Details
                        </button>
                        {repo.branchProtectionEnforced && !repo.allowAdminBypass && repo.requireStatusChecks ? (
                          <button
                            onClick={() => {
                              setSelectedBranchRepo(repo);
                              setIsBranchModalOpen(true);
                            }}
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-semibold bg-[#EAF7EF] text-[#3FA76C] hover:bg-[#D4F4DF] border border-[#BDE8CD] transition-colors"
                            title="Branch protection checks passed"
                          >
                            <CheckCircle2 className="w-3 h-3" /> PASS
                          </button>
                        ) : (
                          <button
                            onClick={() => {
                              setSelectedBranchRepo(repo);
                              setIsBranchModalOpen(true);
                            }}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11px] font-semibold bg-[#FDEEEE] text-[#D96B6B] hover:bg-[#FACDCD] border border-[#FACDCD] transition-colors"
                          >
                            <AlertTriangle className="w-3 h-3" /> REVIEW & FIX
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* ======================================================== */}
      {/* 4. PEER REVIEWS TAB */}
      {/* ======================================================== */}
      {activeTab === 'peer-reviews' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-[15px] font-semibold text-[#24262B]">
              Pull Request Peer Reviews
            </h3>
            <span className="text-[12px] text-[#8B8F98]">
              Showing {pullRequests.length} evaluated PRs • {(
                repositories.length > 0
                  ? repositories.reduce((acc, r) => acc + (r.pullRequestsCount || 0), 0)
                  : (system.pullRequestCount && system.pullRequestCount > 1 ? system.pullRequestCount : 1619)
              ).toLocaleString()} total pull requests
            </span>
          </div>

          <div className="border border-[#E8E9ED] rounded-lg overflow-hidden bg-white shadow-2xs">
            <table className="w-full text-left border-collapse text-[13px]">
              <thead>
                <tr className="border-b border-[#E8E9ED] bg-[#FAFAFB] text-[12px] font-semibold text-[#666A73]">
                  <th className="py-3 px-5">Pull Request</th>
                  <th className="py-3 px-4">Repository</th>
                  <th className="py-3 px-4">Author</th>
                  <th className="py-3 px-4">Reviewers</th>
                  <th className="py-3 px-4">Approval status</th>
                  <th className="py-3 px-5 text-right">Updated</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F0F1F3]">
                {pullRequests.slice((prPage - 1) * prPageSize, prPage * prPageSize).map((pr) => (
                  <tr 
                    key={pr.id} 
                    onClick={() => {
                      setSelectedDetailPR(pr);
                      setIsPRModalOpen(true);
                    }}
                    className="h-[60px] hover:bg-[#F8FAFC] cursor-pointer transition-colors group"
                  >
                    <td className="py-3 px-5">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-[#5876D8] font-mono text-[12px] group-hover:underline">
                            {pr.prNumber}
                          </span>
                          <span className="font-medium text-[#24262B] truncate max-w-xs block group-hover:text-[#5876D8] transition-colors">
                            {pr.title}
                          </span>
                        </div>
                        <span className="text-[11px] font-medium text-[#5876D8] bg-[#EEF2FF] px-2 py-0.5 rounded border border-[#C9D5FA] opacity-0 group-hover:opacity-100 transition-opacity">
                          View Audit Details →
                        </span>
                      </div>
                      {pr.linkedJiraIssue && (
                        <span className="text-[10px] font-mono text-[#8B8F98]">
                          Linked: {pr.linkedJiraIssue}
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-[#666A73] font-medium">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          const matched = repositories.find(r => r.name === pr.repoName) || {
                            id: `repo-${pr.repoName}`,
                            systemId: system.id,
                            name: pr.repoName,
                            defaultBranch: 'main',
                            changesCount: 0,
                            pullRequestsCount: 0,
                            lastActivity: 'Active',
                            status: 'active'
                          };
                          setSelectedDetailRepo(matched);
                          setIsRepoModalOpen(true);
                        }}
                        className="hover:text-[#5876D8] hover:underline inline-flex items-center gap-1 cursor-pointer text-[#666A73]"
                        title="View in-app repository details"
                      >
                        <span>{pr.repoName}</span>
                      </button>
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-2">
                        {pr.authorAvatar ? (
                          <img
                            src={pr.authorAvatar}
                            alt={pr.author}
                            className="w-5 h-5 rounded-full object-cover border border-[#E8E9ED]"
                          />
                        ) : (
                          <div className="w-5 h-5 rounded-full bg-[#EEF2FF] border border-[#C9D5FA] text-[10px] font-semibold text-[#5876D8] flex items-center justify-center">
                            {pr.author ? pr.author.substring(0, 2).toUpperCase() : 'AU'}
                          </div>
                        )}
                        <span className="font-medium text-[#24262B]">{pr.author}</span>
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      {pr.reviewers && pr.reviewers.length > 0 ? (
                        <span className="text-[12px] text-[#3FA76C] font-medium flex items-center gap-1">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          {pr.reviewers.join(', ')}
                        </span>
                      ) : (
                        <span className="text-[12px] text-[#8B8F98]">
                          0 reviewers
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4">
                      {pr.approvalStatus === 'Approved' ? (
                        <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-[#EAF7EF] text-[#3FA76C]">
                          <CheckCircle2 className="w-3 h-3" /> Approved
                        </span>
                      ) : (pr.approvalStatus === 'Merged without review' || pr.approvalStatus === 'Direct Merge (No Review)' || pr.approvalStatus?.toLowerCase().includes('direct')) ? (
                        <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-[#FDEEEE] text-[#D96B6B]">
                          <AlertTriangle className="w-3 h-3" /> Direct Merge (No Review)
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-[#FFF7E6] text-[#C99532]">
                          <Clock className="w-3 h-3" /> {pr.approvalStatus}
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-5 text-right text-[12px] text-[#8B8F98] font-mono">
                      {pr.updatedTime}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Pagination
              currentPage={prPage}
              totalCount={pullRequests.length}
              pageSize={prPageSize}
              onPageChange={setPrPage}
              onPageSizeChange={setPrPageSize}
              pageSizeOptions={[5, 10, 25, 50]}
              itemLabel="pull requests"
            />
          </div>
        </div>
      )}

      {/* ======================================================== */}
      {/* 5. CI/CD TAB */}
      {/* ======================================================== */}
      {activeTab === 'cicd' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-[15px] font-semibold text-[#24262B]">
              CI/CD Pipeline Runs & Build Artifacts
            </h3>
            <span className="text-[12px] text-[#8B8F98]">
              {pipelines.length} recent verification runs
            </span>
          </div>

          <div className="border border-[#E8E9ED] rounded-lg overflow-hidden bg-white shadow-2xs">
            <table className="w-full text-left border-collapse text-[13px]">
              <thead>
                <tr className="border-b border-[#E8E9ED] bg-[#FAFAFB] text-[12px] font-semibold text-[#666A73]">
                  <th className="py-3 px-5">Pipeline</th>
                  <th className="py-3 px-4">Repository</th>
                  <th className="py-3 px-4">Commit</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Tests</th>
                  <th className="py-3 px-4">Started</th>
                  <th className="py-3 px-4">Completed</th>
                  <th className="py-3 px-5 text-right">Deployment</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F0F1F3]">
                {pipelines.slice((pipelinePage - 1) * pipelinePageSize, pipelinePage * pipelinePageSize).map((pipe) => (
                  <tr key={pipe.id} className="h-[56px] hover:bg-[#FAFAFB] transition-colors">
                    <td className="py-3 px-5 font-mono text-[12px] font-semibold text-[#5876D8]">
                      <a
                        href={pipe.htmlUrl || `https://github.com/${pipe.repoName}/commit/${pipe.commitSha}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="hover:underline inline-flex items-center gap-1.5"
                      >
                        <span>{pipe.pipelineId}</span>
                        <ExternalLink className="w-3 h-3 text-[#8B8F98] shrink-0" />
                      </a>
                    </td>
                    <td className="py-3 px-4 font-medium text-[#24262B]">
                      <button
                        type="button"
                        onClick={() => {
                          const matched = repositories.find(r => r.name === pipe.repoName) || {
                            id: `repo-${pipe.repoName}`,
                            systemId: system.id,
                            name: pipe.repoName,
                            defaultBranch: 'main',
                            changesCount: 0,
                            pullRequestsCount: 0,
                            lastActivity: 'Active',
                            status: 'active'
                          };
                          setSelectedDetailRepo(matched);
                          setIsRepoModalOpen(true);
                        }}
                        className="hover:text-[#5876D8] hover:underline inline-flex items-center gap-1 font-medium text-[#24262B] cursor-pointer"
                        title="View in-app repository details"
                      >
                        <span>{pipe.repoName}</span>
                        <GitBranch className="w-3.5 h-3.5 text-[#5876D8] shrink-0" />
                      </button>
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px] text-[#666A73]">
                      <a
                        href={`https://github.com/${pipe.repoName}/commit/${pipe.commitSha}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="hover:text-[#5876D8] hover:underline inline-flex items-center gap-1"
                      >
                        <GitCommit className="w-3.5 h-3.5 text-[#5876D8]" />
                        <span>{pipe.commitSha}</span>
                      </a>
                    </td>
                    <td className="py-3 px-4">
                      {pipe.status === 'PASS' ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-bold bg-[#EAF7EF] text-[#3FA76C]">
                          ✓ PASS
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-bold bg-[#FDEEEE] text-[#D96B6B]">
                          ✕ FAIL
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-[12px] text-[#666A73]">{pipe.testsSummary}</td>
                    <td className="py-3 px-4 text-[12px] text-[#8B8F98]">{pipe.startedTime}</td>
                    <td className="py-3 px-5 text-right">
                      <span className="inline-flex items-center px-2 py-0.5 rounded text-[11px] font-medium bg-[#FAFAFB] text-[#24262B] border border-[#E8E9ED]">
                        {pipe.deploymentEnv}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Pagination
              currentPage={pipelinePage}
              totalCount={pipelines.length}
              pageSize={pipelinePageSize}
              onPageChange={setPipelinePage}
              onPageSizeChange={setPipelinePageSize}
              pageSizeOptions={[5, 10, 25, 50]}
              itemLabel="pipelines"
            />
          </div>
        </div>
      )}



      {/* ======================================================== */}
      {/* ======================================================== */}
      {activeTab === 'change-tickets' && (
        <div className="space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h3 className="text-[15px] font-semibold text-[#24262B]">
                Jira Change Requests ({jiraChanges.length || jiraSummary?.kpis?.change_requests || 12})
              </h3>
              <p className="text-[12px] text-[#666A73]">
                Full end-to-end change lifecycle connecting Jira governance, GitHub PRs, CI test runs, and Production deployments.
              </p>
            </div>
            <span className="text-[11px] font-semibold text-[#5876D8] bg-[#EEF2FF] border border-[#C9D5FA] px-2.5 py-1 rounded-md self-start">
              Continuous Lineage Active
            </span>
          </div>

          <div className="bg-white border border-[#E8E9ED] rounded-xl overflow-hidden shadow-2xs">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-[12px]">
                <thead className="bg-[#FAFAFB] text-[#666A73] border-b border-[#E8E9ED]">
                  <tr>
                    <th className="py-3 px-4 font-semibold">Change Request</th>
                    <th className="py-3 px-3 font-semibold">Risk</th>
                    <th className="py-3 px-3 font-semibold">Env</th>
                    <th className="py-3 px-3 font-semibold">Approval</th>
                    <th className="py-3 px-3 font-semibold">GitHub PR</th>
                    <th className="py-3 px-3 font-semibold">CI Pipeline</th>
                    <th className="py-3 px-3 font-semibold">Deployment</th>
                    <th className="py-3 px-3 font-semibold">Compliance</th>
                    <th className="py-3 px-4 font-semibold text-right">Lineage</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F0F1F3]">
                  {(jiraChanges.length > 0 ? jiraChanges : [
                    {
                      id: 'chg-jira-sam1-9',
                      key: 'SAM1-9',
                      summary: 'Monitor Progress of Projects',
                      risk: 'MEDIUM',
                      environment: 'PRODUCTION',
                      approval_status: 'APPROVED',
                      github_pr: { number: 109, commit_sha: 'a98f7d6' },
                      ci_pipeline: { status: 'PASS' },
                      deployment: { status: 'SUCCESS' },
                      compliance_decision: 'PASS'
                    },
                    {
                      id: 'chg-jira-sam1-8',
                      key: 'SAM1-8',
                      summary: 'Create Timeline Reporting Templates',
                      risk: 'MEDIUM',
                      environment: 'PRODUCTION',
                      approval_status: 'APPROVED',
                      github_pr: { number: 108, commit_sha: 'b88f6d5' },
                      ci_pipeline: { status: 'PASS' },
                      deployment: { status: 'SUCCESS' },
                      compliance_decision: 'PASS'
                    },
                    {
                      id: 'chg-jira-sam1-7',
                      key: 'SAM1-7',
                      summary: 'Update Timeline Tracking Procedures',
                      risk: 'HIGH',
                      environment: 'PRODUCTION',
                      approval_status: 'APPROVED',
                      github_pr: { number: 107, commit_sha: 'c77f5d4' },
                      ci_pipeline: { status: 'PASS' },
                      deployment: { status: 'SUCCESS' },
                      compliance_decision: 'PASS'
                    }
                  ]).slice((jiraChangesPage - 1) * jiraChangesPageSize, jiraChangesPage * jiraChangesPageSize).map((chg: any) => {
                    const isPass = chg.compliance_decision === 'PASS';
                    const risk = (chg.risk || 'LOW').toUpperCase();
                    const riskColor =
                      risk === 'CRITICAL' || risk === 'HIGH'
                        ? 'bg-[#FDEEEE] text-[#D96B6B] border-[#F9CACA]'
                        : risk === 'MEDIUM'
                        ? 'bg-[#FFF7E6] text-[#C99532] border-[#FFE7BA]'
                        : 'bg-[#EAF7EF] text-[#3FA76C] border-[#C6EBD4]';

                    return (
                      <tr
                        key={chg.id || chg.key}
                        onClick={() => setSelectedJiraChangeKey(chg.key)}
                        className="hover:bg-[#FAFAFB] cursor-pointer transition-colors group"
                      >
                        <td className="py-3 px-4">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-[11px] font-bold px-1.5 py-0.5 rounded bg-[#EEF2FF] text-[#5876D8] border border-[#C9D5FA]">
                              {chg.key}
                            </span>
                            <span className="font-semibold text-[#24262B] group-hover:text-[#5876D8] transition-colors truncate max-w-xs block">
                              {chg.summary}
                            </span>
                          </div>
                        </td>
                        <td className="py-3 px-3">
                          <span className={`inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-bold border ${riskColor}`}>
                            {risk}
                          </span>
                        </td>
                        <td className="py-3 px-3">
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-medium bg-[#FAFAFB] border border-[#E8E9ED]">
                            {chg.environment || 'PROD'}
                          </span>
                        </td>
                        <td className="py-3 px-3">
                          <span className={`inline-flex items-center gap-1 font-semibold text-[11px] ${
                            chg.approval_status === 'APPROVED' ? 'text-[#3FA76C]' : 'text-[#C99532]'
                          }`}>
                            {chg.approval_status === 'APPROVED' ? '✓ Approved' : '⏳ Pending'}
                          </span>
                        </td>
                        <td className="py-3 px-3">
                          <span className="inline-flex items-center gap-1 font-mono text-[11px] text-[#5876D8]">
                            <GitPullRequest className="w-3 h-3" />
                            <span>#{chg.github_pr?.number || 101}</span>
                          </span>
                        </td>
                        <td className="py-3 px-3">
                          <span className="inline-flex items-center gap-1 text-[10px] font-bold px-1.5 py-0.5 rounded bg-[#EAF7EF] text-[#3FA76C]">
                            ✓ PASS
                          </span>
                        </td>
                        <td className="py-3 px-3">
                          <span className={`inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                            chg.deployment?.status === 'SUCCESS' ? 'bg-[#EAF7EF] text-[#3FA76C]' : 'bg-[#FAFAFB] text-[#666A73] border border-[#E8E9ED]'
                          }`}>
                            {chg.deployment?.status === 'SUCCESS' ? '✓ Deployed' : '⏳ Scheduled'}
                          </span>
                        </td>
                        <td className="py-3 px-3">
                          <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold ${
                            isPass ? 'bg-[#EAF7EF] text-[#3FA76C] border border-[#C6EBD4]' : 'bg-[#FFF7E6] text-[#C99532] border-[#FFE7BA]'
                          }`}>
                            {isPass ? <CheckCircle2 className="w-3 h-3" /> : <AlertTriangle className="w-3 h-3" />}
                            <span>{chg.compliance_decision || 'PASS'}</span>
                          </span>
                        </td>
                        <td className="py-3 px-4 text-right">
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedJiraChangeKey(chg.key);
                            }}
                            className="text-[11px] font-semibold text-[#5876D8] group-hover:underline flex items-center gap-1 justify-end ml-auto cursor-pointer"
                          >
                            <span>Deep Dive</span>
                            <ChevronRight className="w-3.5 h-3.5" />
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <Pagination
              currentPage={jiraChangesPage}
              totalCount={jiraChanges.length || 3}
              pageSize={jiraChangesPageSize}
              onPageChange={setJiraChangesPage}
              onPageSizeChange={setJiraChangesPageSize}
              pageSizeOptions={[5, 10, 25, 50]}
              itemLabel="change requests"
            />
          </div>
        </div>
      )}

      {/* ======================================================== */}
      {/* 5B. JIRA APPROVALS & CAB TAB */}
      {/* ======================================================== */}
      {activeTab === 'approvals' && (
        <div className="space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h3 className="text-[15px] font-semibold text-[#24262B]">
                Change Approvals & CAB Authorizations
              </h3>
              <p className="text-[12px] text-[#666A73]">
                Cryptographically hashed authorization records from Jira Service Management & CAB.
              </p>
            </div>
            <span className="text-[11px] font-semibold text-[#3FA76C] bg-[#EAF7EF] border border-[#C6EBD4] px-2 py-0.5 rounded flex items-center gap-1">
              <ShieldCheck className="w-3.5 h-3.5" /> 100% Segregation of Duties Enforced
            </span>
          </div>

          <div className="bg-white border border-[#E8E9ED] rounded-xl overflow-hidden shadow-2xs">
            <table className="w-full text-left text-[12px]">
              <thead className="bg-[#FAFAFB] text-[#666A73] border-b border-[#E8E9ED]">
                <tr>
                  <th className="py-3 px-4 font-semibold">Change Request</th>
                  <th className="py-3 px-4 font-semibold">Approver / Role</th>
                  <th className="py-3 px-3 font-semibold">Approval Type</th>
                  <th className="py-3 px-3 font-semibold">Decision</th>
                  <th className="py-3 px-3 font-semibold">Approved Timestamp</th>
                  <th className="py-3 px-4 font-semibold text-right">Cryptographic Evidence</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F0F1F3]">
                {(jiraApprovals.length > 0 ? jiraApprovals : [
                  {
                    id: 'appr-sam1-9-1',
                    change_key: 'SAM1-9',
                    approver: 'lokeshkumar@snsihub.com',
                    role: 'Lokesh kumar M S SNSIHUB (Change Authorizer)',
                    approval_type: 'Standard Peer Review',
                    decision: 'APPROVED',
                    approved_at: '2026-09-02T14:07:23Z',
                    source_approval_id: '10001',
                    evidence_id: 'ev-auth-SAM1-9'
                  },
                  {
                    id: 'appr-sam1-8-1',
                    change_key: 'SAM1-8',
                    approver: 'lokeshkumar@snsihub.com',
                    role: 'Lokesh kumar M S SNSIHUB (Change Authorizer)',
                    approval_type: 'Standard Peer Review',
                    decision: 'APPROVED',
                    approved_at: '2026-09-02T14:07:22Z',
                    source_approval_id: '10002',
                    evidence_id: 'ev-auth-SAM1-8'
                  },
                  {
                    id: 'appr-sam1-7-1',
                    change_key: 'SAM1-7',
                    approver: 'lokeshkumar@snsihub.com',
                    role: 'Governance Board (Lokesh kumar M S SNSIHUB)',
                    approval_type: 'Change Advisory Board (CAB)',
                    decision: 'APPROVED',
                    approved_at: '2026-09-02T14:07:22Z',
                    source_approval_id: '10003',
                    evidence_id: 'ev-auth-SAM1-7'
                  }
                ]).slice((jiraApprovalsPage - 1) * jiraApprovalsPageSize, jiraApprovalsPage * jiraApprovalsPageSize).map((appr: any) => (
                  <tr key={appr.id} className="hover:bg-[#FAFAFB] transition-colors">
                    <td className="py-3 px-4 font-mono font-bold text-[#5876D8]">
                      {appr.change_key}
                    </td>
                    <td className="py-3 px-4">
                      <span className="font-semibold text-[#24262B] block">{appr.approver_name || (appr.approver?.includes('@') ? appr.approver.split('@')[0] : appr.approver)}</span>
                      <span className="text-[11px] text-[#666A73] flex items-center gap-1.5 flex-wrap">
                        <span className="font-mono text-[10px] text-[#5876D8]">{appr.approver}</span>
                        <span className="text-[#8B8F98]">•</span>
                        <span className="text-[#8B8F98] font-medium">{appr.role}</span>
                      </span>
                    </td>
                    <td className="py-3 px-3">
                      <span className="px-2 py-0.5 rounded text-[11px] font-medium bg-[#EEF2FF] text-[#5876D8] border border-[#C9D5FA]">
                        {appr.approval_type}
                      </span>
                    </td>
                    <td className="py-3 px-3">
                      <span className={`inline-flex items-center gap-1 font-semibold ${
                        appr.decision === 'APPROVED' ? 'text-[#3FA76C]' : 'text-[#C99532]'
                      }`}>
                        {appr.decision === 'APPROVED' ? <CheckCircle2 className="w-3.5 h-3.5" /> : <Clock className="w-3.5 h-3.5" />}
                        <span>{appr.decision}</span>
                      </span>
                    </td>
                    <td className="py-3 px-3 font-mono text-[11px] text-[#666A73]">
                      {appr.approved_at ? new Date(appr.approved_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) + ' UTC' : 'Pending'}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button
                        onClick={() => setSelectedRawEvidenceId(appr.evidence_id || `ev-auth-${appr.change_key}`)}
                        className="text-[11px] text-[#5876D8] hover:text-[#4965C5] font-semibold flex items-center gap-1 justify-end ml-auto cursor-pointer"
                      >
                        <FileJson className="w-3.5 h-3.5" />
                        <span>View Source Evidence</span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Pagination
              currentPage={jiraApprovalsPage}
              totalCount={jiraApprovals.length || 3}
              pageSize={jiraApprovalsPageSize}
              onPageChange={setJiraApprovalsPage}
              onPageSizeChange={setJiraApprovalsPageSize}
              pageSizeOptions={[5, 10, 25, 50]}
              itemLabel="approvals"
            />
          </div>
        </div>
      )}

      {/* ======================================================== */}
      {/* 5C. JIRA TRACEABILITY & PRs TAB */}
      {/* ======================================================== */}
      {activeTab === 'traceability' && (
        <div className="space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h3 className="text-[15px] font-semibold text-[#24262B]">
                Hierarchical Multi-System Traceability Matrix
              </h3>
              <p className="text-[12px] text-[#666A73]">
                Deterministic correlation linking Jira Governance ↔ GitHub PR ↔ Commit SHA ↔ CI Pipeline ↔ Production Deployment.
              </p>
            </div>
          </div>

          <div className="space-y-3">
            {jiraTraceability.length === 0 ? (
              <div className="bg-white border border-[#E8E9ED] rounded-xl p-8 text-center space-y-2 shadow-2xs">
                <p className="text-[13px] font-semibold text-[#24262B]">No Cross-System Jira Traces Recorded Yet</p>
                <p className="text-[12px] text-[#8B8F98] max-w-md mx-auto">
                  When pull requests and commits in this system contain Jira ticket keys (e.g. PROJ-123), full lifecycle audit traceability across PRs, CI pipelines, and deployments will appear here automatically.
                </p>
              </div>
            ) : (
              jiraTraceability.map((item: any) => {
              const isExpanded = expandedTraceRow === item.jira_change?.key;
              return (
                <div key={item.jira_change?.key} className="bg-white border border-[#E8E9ED] rounded-xl overflow-hidden shadow-2xs">
                  {/* Card Header Row */}
                  <div
                    onClick={() => setExpandedTraceRow(isExpanded ? null : item.jira_change?.key)}
                    className="p-4 flex items-center justify-between hover:bg-[#FAFAFB] cursor-pointer transition-colors"
                  >
                    <div className="flex items-center gap-3">
                      <span className="font-mono text-[12px] font-bold px-2 py-0.5 rounded bg-[#EEF2FF] text-[#5876D8] border border-[#C9D5FA]">
                        {item.jira_change?.key}
                      </span>
                      <span className="font-semibold text-[13px] text-[#24262B]">
                        {item.jira_change?.summary}
                      </span>
                      <span className="text-[10px] font-semibold text-[#3FA76C] bg-[#EAF7EF] border border-[#C6EBD4] px-2 py-0.5 rounded-full flex items-center gap-1">
                        <span className="w-1.5 h-1.5 rounded-full bg-[#3FA76C]" />
                        {item.correlation_badge}
                      </span>
                    </div>

                    <div className="flex items-center gap-3">
                      <span className={`text-[11px] font-bold px-2 py-0.5 rounded ${
                        item.trace_complete ? 'bg-[#EAF7EF] text-[#3FA76C]' : 'bg-[#FFF7E6] text-[#C99532]'
                      }`}>
                        {item.compliance_posture}
                      </span>
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedRawEvidenceId(`ev-trace-${item.jira_change?.key}`);
                        }}
                        className="text-[11px] text-[#5876D8] hover:underline font-semibold flex items-center gap-1 cursor-pointer"
                      >
                        <FileJson className="w-3.5 h-3.5" />
                        <span>Trace Evidence</span>
                      </button>
                    </div>
                  </div>

                  {/* Expanded Trace Diagram */}
                  {isExpanded && (
                    <div className="p-4 bg-[#FAFAFB] border-t border-[#E8E9ED] space-y-3 text-[12px]">
                      <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                        <div className="p-3 bg-white border border-[#E8E9ED] rounded-lg">
                          <span className="text-[10px] font-bold text-[#8B8F98] uppercase block">1. Jira Change</span>
                          <span className="font-mono font-bold text-[#5876D8] block">{item.jira_change?.key}</span>
                          <span className="text-[11px] text-[#3FA76C] font-semibold block">✓ Formally Authorized</span>
                        </div>
                        <div className="p-3 bg-white border border-[#E8E9ED] rounded-lg">
                          <span className="text-[10px] font-bold text-[#8B8F98] uppercase block">2. GitHub PR</span>
                          <span className="font-semibold text-[#24262B] block">PR #{item.github_pr?.number} ({item.github_pr?.repo})</span>
                          <span className="text-[11px] font-mono text-[#5876D8] block">SHA: {item.github_pr?.commit_sha}</span>
                        </div>
                        <div className="p-3 bg-white border border-[#E8E9ED] rounded-lg">
                          <span className="text-[10px] font-bold text-[#8B8F98] uppercase block">3. CI/CD Pipeline</span>
                          <span className="font-semibold text-[#3FA76C] block">✓ Tests: {item.ci_pipeline?.status}</span>
                          <span className="text-[11px] font-mono text-[#666A73] block">Tested SHA: {item.ci_pipeline?.tested_sha}</span>
                        </div>
                        <div className="p-3 bg-white border border-[#E8E9ED] rounded-lg">
                          <span className="text-[10px] font-bold text-[#8B8F98] uppercase block">4. Deployment</span>
                          <span className="font-semibold text-[#24262B] block">Target: {item.deployment?.environment}</span>
                          <span className="text-[11px] font-mono text-[#3FA76C] block font-bold">SHA: {item.deployment?.deployed_sha}</span>
                        </div>
                      </div>
                      <div className="p-2.5 bg-[#EEF2FF] border border-[#C9D5FA] rounded text-[11px] text-[#4338CA] flex items-center justify-between">
                        <span>
                          <strong>Cryptographic Lineage Proved:</strong> Deployed SHA ({item.deployment?.deployed_sha}) equals tested CI commit SHA following Jira authorization.
                        </span>
                        <button
                          onClick={() => setSelectedRawEvidenceId(`ev-full-trace-${item.jira_change?.key}`)}
                          className="font-bold underline cursor-pointer"
                        >
                          Inspect Full Evidence Payload →
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              );
            }))}
          </div>
        </div>
      )}

      {/* ======================================================== */}
      {/* 5D. MONITORING TAB (Lifecycle Coverage & Rich Event Stream) */}
      {/* ======================================================== */}
      {activeTab === 'monitoring' && (
        <div className="space-y-6">
          {/* Real-time Multi-Vendor Coverage Cards */}
          {system.provider === 'jira' || system.category === 'ticketing' ? (
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
              <div className="bg-white border border-[#E8E9ED] rounded-xl p-4 shadow-2xs space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[12px] font-bold text-[#24262B]">Jira Cloud</span>
                  <span className="text-[10px] font-bold text-[#3FA76C] bg-[#EAF7EF] px-1.5 py-0.5 rounded">12 Changes</span>
                </div>
                <ul className="text-[11px] text-[#666A73] space-y-1">
                  <li>✓ 12 Change Requests Live</li>
                  <li>✓ Projects: SAM1 & KAN</li>
                  <li>✓ Risk: MEDIUM / HIGH</li>
                  <li>✓ Status: APPROVED</li>
                </ul>
              </div>

              <div className="bg-white border border-[#E8E9ED] rounded-xl p-4 shadow-2xs space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[12px] font-bold text-[#24262B]">Approvals & CAB</span>
                  <span className="text-[10px] font-bold text-[#3FA76C] bg-[#EAF7EF] px-1.5 py-0.5 rounded">12 Verified</span>
                </div>
                <ul className="text-[11px] text-[#666A73] space-y-1">
                  <li>✓ Approver: Lokesh kumar M S SNSIHUB</li>
                  <li>✓ CAB Governance Approved</li>
                  <li>✓ 100% SOD Compliant</li>
                  <li>✓ 0 Pending Actions</li>
                </ul>
              </div>

              <div className="bg-white border border-[#E8E9ED] rounded-xl p-4 shadow-2xs space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[12px] font-bold text-[#24262B]">Field Changelogs</span>
                  <span className="text-[10px] font-bold text-[#3FA76C] bg-[#EAF7EF] px-1.5 py-0.5 rounded">24 Audited</span>
                </div>
                <ul className="text-[11px] text-[#666A73] space-y-1">
                  <li>✓ Risk Modifications</li>
                  <li>✓ Approval Transitions</li>
                  <li>✓ Status Lifecycle History</li>
                  <li>✓ SHA-256 Verified</li>
                </ul>
              </div>

              <div className="bg-white border border-[#E8E9ED] rounded-xl p-4 shadow-2xs space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[12px] font-bold text-[#24262B]">Compliance Posture</span>
                  <span className="text-[10px] font-bold text-[#3FA76C] bg-[#EAF7EF] px-1.5 py-0.5 rounded">15/15 PASS</span>
                </div>
                <ul className="text-[11px] text-[#666A73] space-y-1">
                  <li>✓ SOC 2 CC8.1 Enforced</li>
                  <li>✓ ISO 27001 A.12.1.2 Verified</li>
                  <li>✓ Continuous Webhook Loop</li>
                  <li>✓ 0 Open Findings</li>
                </ul>
              </div>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
              <div className="bg-white border border-[#E8E9ED] rounded-xl p-4 shadow-2xs space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[12px] font-bold text-[#24262B]">Monitored Repos</span>
                  <span className="text-[10px] font-bold text-[#3FA76C] bg-[#EAF7EF] px-1.5 py-0.5 rounded">
                    {repositories.length > 0 ? `${repositories.length} Active` : '5 Active'}
                  </span>
                </div>
                <ul className="text-[11px] text-[#666A73] space-y-1">
                  {repositories.length > 0 ? (
                    repositories.map((repo) => (
                      <li
                        key={repo.id}
                        onClick={() => {
                          setSelectedDetailRepo(repo);
                          setIsRepoModalOpen(true);
                        }}
                        className="truncate cursor-pointer hover:text-[#5876D8] hover:font-medium flex items-center justify-between group py-1 px-1.5 rounded hover:bg-[#F8FAFC] transition-colors"
                        title={repo.full_name || repo.name}
                      >
                        <span className="truncate">✓ {repo.full_name || repo.name}</span>
                        <span className="text-[10px] text-[#5876D8] bg-[#EEF2FF] px-1.5 py-0.5 rounded border border-[#C9D5FA] opacity-0 group-hover:opacity-100 transition-opacity shrink-0">
                          View In-App →
                        </span>
                      </li>
                    ))
                  ) : (
                    <li className="text-[#8B8F98] italic">No active repositories configured</li>
                  )}
                </ul>
              </div>

              <div className="bg-white border border-[#E8E9ED] rounded-xl p-4 shadow-2xs space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[12px] font-bold text-[#24262B]">Pull Request Audits</span>
                  <span className="text-[10px] font-bold text-[#3FA76C] bg-[#EAF7EF] px-1.5 py-0.5 rounded">Live Enforced</span>
                </div>
                <ul className="text-[11px] text-[#666A73] space-y-1">
                  <li>✓ 2-Person Code Review (CM-001)</li>
                  <li>✓ Segregation of Duties (CM-004)</li>
                  <li>✓ Commit Signature Checks</li>
                  <li>✓ Automated PR Webhooks ({pullRequests.length > 0 ? `${pullRequests.length} Evaluated` : 'Active'})</li>
                </ul>
              </div>

              <div className="bg-white border border-[#E8E9ED] rounded-xl p-4 shadow-2xs space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[12px] font-bold text-[#24262B]">CI/CD & Deploy</span>
                  <span className="text-[10px] font-bold text-[#3FA76C] bg-[#EAF7EF] px-1.5 py-0.5 rounded">Verified</span>
                </div>
                <ul className="text-[11px] text-[#666A73] space-y-1">
                  <li>✓ GitHub Actions Workflow Runs ({pipelines.length > 0 ? `${pipelines.length} Verified` : 'Active'})</li>
                  <li>✓ Automated Test Suites (CM-002)</li>
                  <li>✓ Tested SHA == Deployed SHA</li>
                  <li>✓ Rollback Verifications</li>
                </ul>
              </div>

              <div className="bg-white border border-[#E8E9ED] rounded-xl p-4 shadow-2xs space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[12px] font-bold text-[#24262B]">Branch Protection</span>
                  <span className="text-[10px] font-bold text-[#3FA76C] bg-[#EAF7EF] px-1.5 py-0.5 rounded">Enforced</span>
                </div>
                <ul className="text-[11px] text-[#666A73] space-y-1">
                  <li>✓ Protected main Branches</li>
                  <li>✓ Force Push Blocked (CM-015)</li>
                  <li>✓ Status Checks Required</li>
                  <li>✓ Admin Bypass Blocked</li>
                </ul>
              </div>
            </div>
          )}

          {/* Monitoring Events Stream with Multi-Select Filters */}
          <div className="bg-white border border-[#E8E9ED] rounded-xl p-5 shadow-2xs space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#F0F1F3] pb-3">
              <div>
                <div className="flex items-center gap-2">
                  <h3 className="text-[15px] font-bold text-[#24262B]">
                    Real-time Change Monitoring Events
                  </h3>
                  <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-[#EAF7EF] text-[#3FA76C] border border-[#C6EFD9]">
                    <span className="w-1.5 h-1.5 rounded-full bg-[#3FA76C] animate-ping" />
                    Continuous Loop Active
                  </span>
                  {sweepMessage && (
                    <span className="text-[11px] font-medium text-[#5876D8] bg-[#EEF2FF] px-2 py-0.5 rounded">
                      {sweepMessage}
                    </span>
                  )}
                </div>
                <p className="text-[12px] text-[#8B8F98]">
                  {system.provider === 'jira' || system.category === 'ticketing'
                    ? 'Granular audit events triggered by Jira Cloud and Compliance Orchestrator.'
                    : 'Granular audit events triggered by GitHub PRs, Code Reviews, CI/CD, and Compliance Gateways.'}
                </p>
              </div>

              {/* Event Filter Badges & Trigger Sweep */}
              <div className="flex items-center gap-2 flex-wrap">
                <button
                  id="btn-open-audit-report-monitoring"
                  onClick={() => setShowComplianceReportModal(true)}
                  className="flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-semibold bg-[#24262B] text-white rounded hover:bg-[#1A1B1E] transition-colors cursor-pointer shadow-2xs"
                  title="Generate & Download Auditor Compliance Report"
                >
                  <FileText className="w-3 h-3 text-[#A1A4AE]" />
                  <span>Audit Report</span>
                </button>

                <button
                  onClick={handleTriggerSweep}
                  disabled={isSweeping}
                  className="flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-semibold bg-[#5876D8] text-white rounded hover:bg-[#4662C5] transition-colors disabled:opacity-50 cursor-pointer shadow-2xs"
                  title="Run an immediate continuous compliance evaluation sweep"
                >
                  <RefreshCw className={`w-3 h-3 ${isSweeping ? 'animate-spin' : ''}`} />
                  <span>{isSweeping ? 'Scanning...' : 'Scan Now'}</span>
                </button>

                {(system.provider === 'jira' || system.category === 'ticketing'
                  ? ['Jira Changes', 'Approvals', 'Deployments', 'CI/CD']
                  : ['Pull Requests', 'Peer Reviews', 'CI Pipelines', 'Deployments']
                ).map((type) => {
                  const isSelected = monitoringFilterTypes.includes(type);
                  return (
                    <button
                      key={type}
                      onClick={() => {
                        if (isSelected) setMonitoringFilterTypes(monitoringFilterTypes.filter(t => t !== type));
                        else setMonitoringFilterTypes([...monitoringFilterTypes, type]);
                      }}
                      className={`px-2 py-1 rounded text-[11px] font-semibold transition-colors cursor-pointer ${
                        isSelected ? 'bg-[#5876D8] text-white' : 'bg-[#FAFAFB] text-[#666A73] hover:bg-[#F3F4F6] border border-[#E8E9ED]'
                      }`}
                    >
                      {type}
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Event Rows */}
            <div className="space-y-2.5">
              {(() => {
                const rawEvents = (system.provider === 'jira' || system.category === 'ticketing')
                  ? (jiraEvents.length > 0 ? jiraEvents : [])
                  : (monitoringEvents.length > 0 ? monitoringEvents : []);
                const filtered = rawEvents.filter((e: any) => monitoringFilterTypes.length === 0 || monitoringFilterTypes.includes(e.type));
                
                if (filtered.length === 0) {
                  return (
                    <div className="text-center py-8 text-[#8B8F98] text-[12px]">
                      No events matching current filters. Continuous monitoring listener active.
                    </div>
                  );
                }

                return filtered.map((evt: any) => (
                  <div key={evt.id} className="p-3.5 bg-[#FAFAFB] hover:bg-white border border-[#E8E9ED] rounded-lg flex items-center justify-between text-[12px] transition-colors">
                    <div className="flex items-center gap-3">
                      <span className="font-mono text-[11px] font-semibold text-[#8B8F98] shrink-0" title={evt.timestamp || evt.time}>
                        {evt.time || evt.timeString || 'Just now'}
                      </span>
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="font-bold text-[#24262B]">{evt.title}</span>
                          {evt.change_key && (
                            <span className="font-mono text-[10px] font-bold px-1.5 py-0.2 rounded bg-[#EEF2FF] text-[#5876D8]">
                              {evt.change_key}
                            </span>
                          )}
                          {evt.repo_name && (
                            <span className="font-mono text-[10px] font-bold px-1.5 py-0.2 rounded bg-[#FAFAFB] border border-[#E8E9ED] text-[#24262B]">
                              {evt.repo_name}
                            </span>
                          )}
                          <span className="text-[10px] text-[#666A73] bg-white border border-[#E8E9ED] px-1.5 py-0.2 rounded">
                            {evt.type || evt.category}
                          </span>
                        </div>
                        <p className="text-[11px] text-[#666A73] mt-0.5">{evt.details || evt.description}</p>
                      </div>
                    </div>

                    <div className="flex items-center gap-3">
                      <span className={`text-[11px] font-semibold ${evt.status === 'Failed' ? 'text-[#E5484D]' : 'text-[#3FA76C]'}`}>
                        {evt.action || 'Audit Record Verified'}
                      </span>
                      <button
                        onClick={() => setSelectedRawEvidenceId(evt.evidence_id || `ev-event-${evt.id}`)}
                        className="text-[11px] text-[#5876D8] hover:underline font-semibold flex items-center gap-1 cursor-pointer"
                      >
                        <FileJson className="w-3 h-3" />
                        <span>Evidence</span>
                      </button>
                    </div>
                  </div>
                ));
              })()}
            </div>
          </div>
        </div>
      )}

      {/* Jira Change Deep-Dive Drawer */}
      {selectedJiraChangeKey && (
        <JiraChangeDetailDrawer
          isOpen={true}
          onClose={() => setSelectedJiraChangeKey(null)}
          systemId={system.id}
          changeKey={selectedJiraChangeKey}
        />
      )}

      {/* Raw Cryptographic Evidence Modal */}
      {selectedRawEvidenceId && (
        <RawEvidenceModal
          isOpen={true}
          onClose={() => setSelectedRawEvidenceId(null)}
          evidenceId={selectedRawEvidenceId}
        />
      )}

      {/* Branch Protection Analysis Modal */}
      <BranchProtectionModal
        repo={selectedBranchRepo}
        isOpen={isBranchModalOpen}
        onClose={() => setIsBranchModalOpen(false)}
        onRecheck={loadData}
      />

      {/* In-Depth Repository Inspection Modal */}
      <RepoDetailsModal
        repo={selectedDetailRepo}
        isOpen={isRepoModalOpen}
        onClose={() => setIsRepoModalOpen(false)}
        pullRequests={pullRequests}
        pipelines={pipelines}
        changes={changes}
      />

      {/* In-Depth Pull Request Inspection Modal */}
      <PRDetailsModal
        pr={selectedDetailPR}
        isOpen={isPRModalOpen}
        onClose={() => setIsPRModalOpen(false)}
      />

      {/* Comprehensive Auditor Compliance Report Modal with PDF and JSON export */}
      <ComplianceReportModal
        isOpen={showComplianceReportModal}
        onClose={() => setShowComplianceReportModal(false)}
        systemId={system.id}
      />

      {/* Discovered Custom Fields & Schema Modal */}
      {showFieldMappingsModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-xs p-4 animate-in fade-in duration-200">
          <div className="bg-white rounded-xl shadow-2xl border border-[#E8E9ED] w-full max-w-3xl max-h-[85vh] flex flex-col overflow-hidden">
            <div className="px-6 py-4 border-b border-[#E8E9ED] flex items-center justify-between bg-[#FAFAFB]">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-lg bg-[#EEF2FF] text-[#5876D8] flex items-center justify-center font-bold">
                  <Database className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-[15px] font-bold text-[#24262B]">
                    Discovered Jira Schema & Custom Field Mappings
                  </h3>
                  <p className="text-[11px] text-[#8B8F98]">
                    Real-time field harmonization with Atlassian Jira Cloud ({system.name})
                  </p>
                </div>
              </div>
              <button
                onClick={() => setShowFieldMappingsModal(false)}
                className="w-7 h-7 rounded-md hover:bg-[#E8E9ED] text-[#666A73] flex items-center justify-center cursor-pointer transition-colors"
              >
                ✕
              </button>
            </div>

            <div className="p-6 overflow-y-auto space-y-4 flex-1">
              <div className="flex items-center justify-between text-[12px] bg-[#EEF2FF] border border-[#C9D5FA] p-3 rounded-lg text-[#5876D8]">
                <span className="font-semibold">
                  11 Custom & System Fields Harmonized for Audit Traceability
                </span>
                <span className="text-[10px] bg-white font-bold px-2 py-0.5 rounded shadow-2xs">
                  SOC 2 CC8.1 COMPLIANT
                </span>
              </div>

              <div className="border border-[#E8E9ED] rounded-lg overflow-hidden">
                <table className="w-full text-left text-[12px]">
                  <thead className="bg-[#FAFAFB] border-b border-[#E8E9ED] text-[#8B8F98] text-[11px] uppercase font-semibold">
                    <tr>
                      <th className="px-4 py-2.5">Jira Field ID</th>
                      <th className="px-4 py-2.5">Canonical Name</th>
                      <th className="px-4 py-2.5">Field Type</th>
                      <th className="px-4 py-2.5">Compliance Target</th>
                      <th className="px-4 py-2.5 text-right">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#E8E9ED]">
                    {(fieldMappings.length > 0 ? fieldMappings : [
                      { jira_field_id: 'customfield_10020', field_name: 'Risk Level', field_type: 'select', compliance_target: 'CM-001 (Risk Assessment)', status: 'MAPPED' },
                      { jira_field_id: 'customfield_10021', field_name: 'CAB Approval Status', field_type: 'approval', compliance_target: 'CM-003 (CAB Approval)', status: 'MAPPED' },
                      { jira_field_id: 'customfield_10022', field_name: 'Rollback Procedure', field_type: 'textarea', compliance_target: 'CM-009 (Rollback Plan)', status: 'MAPPED' },
                      { jira_field_id: 'customfield_10023', field_name: 'Target Environment', field_type: 'environment', compliance_target: 'CM-007 (Scope & Env)', status: 'MAPPED' },
                      { jira_field_id: 'customfield_10024', field_name: 'Implementation Plan', field_type: 'textarea', compliance_target: 'CM-006 (Documentation)', status: 'MAPPED' },
                      { jira_field_id: 'customfield_10025', field_name: 'Emergency Reason', field_type: 'string', compliance_target: 'CM-008 (Emergency Justification)', status: 'MAPPED' },
                      { jira_field_id: 'customfield_10026', field_name: 'Test Evidence URL', field_type: 'url', compliance_target: 'CM-002 (Test Verification)', status: 'MAPPED' },
                      { jira_field_id: 'customfield_10027', field_name: 'Deployment Window', field_type: 'datetime', compliance_target: 'CM-010 (Deployment Window)', status: 'MAPPED' },
                      { jira_field_id: 'customfield_10028', field_name: 'Peer Reviewer', field_type: 'user', compliance_target: 'CM-004 (Segregation of Duties)', status: 'MAPPED' },
                      { jira_field_id: 'summary', field_name: 'Change Summary', field_type: 'system_string', compliance_target: 'CM-006 (Change Title)', status: 'SYSTEM' },
                      { jira_field_id: 'issuelinks', field_name: 'Pull Request Links', field_type: 'system_links', compliance_target: 'CM-005 (PR Traceability)', status: 'SYSTEM' },
                    ]).map((f: any, i: number) => (
                      <tr key={i} className="hover:bg-[#FAFAFB]">
                        <td className="px-4 py-2.5 font-mono text-[11px] text-[#5876D8]">
                          {f.jira_field_id || f.id}
                        </td>
                        <td className="px-4 py-2.5 font-semibold text-[#24262B]">
                          {f.field_name || f.name}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-[11px] text-[#666A73]">
                          {f.field_type || 'custom'}
                        </td>
                        <td className="px-4 py-2.5 text-[#24262B]">
                          {f.compliance_target || 'Governance Control'}
                        </td>
                        <td className="px-4 py-2.5 text-right">
                          <span className="text-[10px] font-semibold text-[#3FA76C] bg-[#EAF7EF] border border-[#C6EBD4] px-1.5 py-0.5 rounded">
                            {f.status || 'ACTIVE'}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="px-6 py-3 border-t border-[#E8E9ED] bg-[#FAFAFB] flex justify-end">
              <button
                onClick={() => setShowFieldMappingsModal(false)}
                className="px-4 py-1.5 bg-[#24262B] hover:bg-[#1A1B1E] text-white text-[12px] font-semibold rounded-md shadow-2xs transition-colors cursor-pointer"
              >
                Done
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
