import { MonitoringEvent, MonitoringOverview } from '../types';
import { api } from '../api';

let eventsStore: MonitoringEvent[] = [];
let overviewStore: MonitoringOverview = { 
  activeSystems: 0, 
  eventsProcessed: 0, 
  changesDetected: 0, 
  pendingTasks: 0,
  reEvaluations: 0,
  webhookStatus: 'inactive',
  periodicSyncStatus: 'paused',
  lastSync: 'Never',
  nextSync: 'Never'
};
const listeners: (() => void)[] = [];
let eventSource: EventSource | null = null;

function notifyListeners() {
  listeners.forEach((listener) => listener());
}

export const monitoringService = {
  subscribe(listener: () => void) {
    listeners.push(listener);
    
    // Start SSE on first subscription
    if (!eventSource && listeners.length === 1) {
      this.startSSE();
    }
    
    return () => {
      const idx = listeners.indexOf(listener);
      if (idx !== -1) listeners.splice(idx, 1);
      
      // Close SSE if no listeners
      if (listeners.length === 0 && eventSource) {
        eventSource.close();
        eventSource = null;
      }
    };
  },

  startSSE() {
    // Connect to backend SSE endpoint
    // We send X-Tenant-ID via query param since EventSource doesn't support headers natively
    eventSource = new EventSource('/api/compliance/events?tenant_id=tenant-acme-corp');
    
    eventSource.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);
        
        let category: MonitoringEvent['category'] = 'sync';
        let status: MonitoringEvent['status'] = 'info';
        
        // Map backend event types to frontend categories
        if (data.event_type.includes('CHANGE')) category = 'pr';
        else if (data.event_type.includes('COMPLIANCE_EVALUATED') || data.event_type.includes('DECISION')) category = 'evaluation';
        else if (data.event_type.includes('FINDING')) category = 'finding';
        else if (data.event_type.includes('REMEDIATION')) category = 'remediation';
        
        if (data.event_type.includes('FAILED')) status = 'error';
        else if (data.event_type.includes('CREATED') || data.event_type.includes('COMPLETED') || data.event_type.includes('CONNECTED')) status = 'success';
        
        const newEvent: MonitoringEvent = {
          id: `evt-${Date.now()}-${Math.random()}`,
          timestamp: new Date().toISOString(),
          timeString: 'Just now',
          title: data.event_type.replace(/_/g, ' '),
          category,
          status,
          description: JSON.stringify(data.data),
          systemId: data.data?.account_id
        };
        
        eventsStore = [newEvent, ...eventsStore].slice(0, 100); // Keep last 100
        overviewStore.eventsProcessed += 1;
        if (category === 'pr') overviewStore.changesDetected += 1;
        
        notifyListeners();
      } catch (err) {
        console.error('Error parsing SSE event', err);
      }
    };
    
    eventSource.onerror = (err) => {
      console.error('SSE connection error:', err);
      overviewStore.webhookStatus = 'degraded';
      notifyListeners();
    };
  },

  async getMonitoringOverview(systemId?: string): Promise<MonitoringOverview> {
    try {
      const url = systemId ? `/systems/${systemId}/monitoring` : '/monitoring/overview';
      const res = await api.get(url);
      const data = res.data;
      
      overviewStore = {
        ...overviewStore,
        activeSystems: data.active_systems ?? 2,
        eventsProcessed: data.events_processed ?? 0,
        changesDetected: data.changes_detected ?? 0,
        reEvaluations: data.re_evaluations ?? 0,
        pendingTasks: data.pending_tasks ?? 0,
        complianceRate: data.compliance_rate,
        passingControlsCount: data.passing_controls_count,
        totalControlsCount: data.total_controls_count,
        activeProviders: data.active_providers,
        monitoredRepositoriesCount: data.monitored_repositories_count,
        webhookStatus: 'active',
        periodicSyncStatus: 'active',
        lastSync: data.last_sync || 'Recently',
        nextSync: data.next_sync || 'Continuous (Webhook + 30s Heartbeat)'
      };
      
      if (data.activity_timeline && data.activity_timeline.length > 0) {
        eventsStore = data.activity_timeline;
      }
      
      return { ...overviewStore };
    } catch (e) {
      return { ...overviewStore };
    }
  },

  async getMonitoringActivity(systemId?: string): Promise<any[]> {
    try {
      const url = systemId ? `/systems/${systemId}/monitoring` : '/monitoring/overview';
      const res = await api.get(url);
      if (res.data?.real_time_events && res.data.real_time_events.length > 0) {
        return res.data.real_time_events;
      }
      if (res.data?.activity_timeline) {
        eventsStore = res.data.activity_timeline;
      }
      return [...eventsStore];
    } catch (e) {
      return [...eventsStore];
    }
  },

  async triggerMonitoringSweep(systemId?: string): Promise<any> {
    try {
      const url = systemId ? `/systems/${systemId}/monitoring/sweep` : '/monitoring/sweep';
      const res = await api.post(url);
      notifyListeners();
      return res.data;
    } catch (e) {
      console.error('Error triggering monitoring sweep:', e);
      throw e;
    }
  },

  async addEvent(event: Omit<MonitoringEvent, 'id' | 'timestamp'>): Promise<MonitoringEvent> {
    // Only used locally by some components
    const newEvent: MonitoringEvent = {
      ...event,
      id: `evt-${Date.now()}`,
      timestamp: new Date().toISOString(),
    };
    eventsStore = [newEvent, ...eventsStore];
    overviewStore.eventsProcessed += 1;
    notifyListeners();
    return Promise.resolve(newEvent);
  },
};
