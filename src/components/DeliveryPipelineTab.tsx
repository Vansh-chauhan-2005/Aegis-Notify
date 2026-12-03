'use client';

import React, { useState, useEffect, useCallback } from 'react';
import {
  GitBranch,
  RefreshCw,
  Play,
  CheckCircle2,
  XCircle,
  Clock,
  AlertTriangle,
  Ban,
} from 'lucide-react';
import { safeReadJson } from '../lib/http/safeJson.js';

interface DeliveryPipelineTabProps {
  isAdmin: boolean;
  userId?: string;
}

export default function DeliveryPipelineTab({ isAdmin }: DeliveryPipelineTabProps) {
  const [jobs, setJobs] = useState<any[]>([]);
  const [stats, setStats] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [simulating, setSimulating] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const token =
        typeof window !== 'undefined' ? window.localStorage.getItem('aegis_auth_token') : null;
      if (!token) return;
      const headers = { Authorization: `Bearer ${token}` };
      const [jobsRes, statsRes] = await Promise.all([
        fetch('/api/v1/delivery/jobs?limit=50', { headers }),
        fetch('/api/v1/delivery/stats', { headers }),
      ]);
      const [jobsJson, statsJson] = await Promise.all([
        safeReadJson(jobsRes),
        safeReadJson(statsRes),
      ]);
      if (jobsJson?.success && Array.isArray(jobsJson?.data?.jobs)) {
        setJobs(jobsJson.data.jobs);
      }
      if (statsJson?.success && statsJson?.data) {
        setStats(statsJson.data);
      }
    } catch {
      // Non-fatal
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleSimulate = async () => {
    setSimulating(true);
    setNotice(null);
    try {
      const token = window.localStorage.getItem('aegis_auth_token');
      const res = await fetch('/api/v1/delivery/simulate', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token || ''}`,
        },
        body: JSON.stringify({ scenario: 'fallback_escalation' }),
      });
      const json = await safeReadJson(res);
      setNotice(json?.message || 'Fallback delivery simulation executed.');
      await loadData();
    } catch (err: any) {
      setNotice(err?.message || 'Simulation failed.');
    } finally {
      setSimulating(false);
    }
  };

  const handleCancelJob = async (jobId: string) => {
    try {
      const token = window.localStorage.getItem('aegis_auth_token');
      await fetch(`/api/v1/delivery/jobs/${encodeURIComponent(jobId)}/cancel`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token || ''}` },
      });
      await loadData();
    } catch {
      // ignore
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-lg font-display font-semibold text-[#16161D] flex items-center gap-2">
            <GitBranch className="w-5 h-5 text-[#D9468F]" />
            Multi-Channel Fallback Delivery Pipeline
          </h3>
          <p className="text-sm text-[#6F6C7A]">
            Tracks WebSocket, Push, WhatsApp, SMS, and Email fallback state-machine transitions.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void loadData()}
            className="px-3.5 py-2 rounded-xl text-xs font-semibold bg-[#FFFDF9] border border-[#E5DDD0] text-[#16161D] hover:border-[#D9468F] flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          {isAdmin && (
            <button
              type="button"
              onClick={() => void handleSimulate()}
              disabled={simulating}
              className="px-4 py-2 rounded-xl text-xs font-semibold bg-[#16161D] text-[#FAF6F0] hover:bg-[#2A2A35] disabled:opacity-60 flex items-center gap-1.5 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              {simulating ? 'Simulating...' : 'Run Fallback Simulation'}
            </button>
          )}
        </div>
      </div>

      {notice && (
        <div className="px-4 py-3 rounded-xl bg-[#FCECF4] border border-[#F2C4DC] text-xs font-medium text-[#9A1E5B]">
          {notice}
        </div>
      )}

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        <div className="p-4 rounded-2xl bg-[#FFFDF9] border border-[#E5DDD0]">
          <div className="text-xs text-[#6F6C7A]">Total Jobs</div>
          <div className="text-2xl font-mono-tech font-bold text-[#16161D] mt-1">
            {stats?.totalJobs ?? jobs.length}
          </div>
        </div>
        <div className="p-4 rounded-2xl bg-[#FFFDF9] border border-[#E5DDD0]">
          <div className="text-xs text-[#6F6C7A]">Acknowledged</div>
          <div className="text-2xl font-mono-tech font-bold text-emerald-700 mt-1">
            {stats?.ackedCount ?? jobs.filter((j) => j.state === 'ACKED').length}
          </div>
        </div>
        <div className="p-4 rounded-2xl bg-[#FFFDF9] border border-[#E5DDD0]">
          <div className="text-xs text-[#6F6C7A]">In Flight / Fallback</div>
          <div className="text-2xl font-mono-tech font-bold text-amber-700 mt-1">
            {stats?.inFlightCount ??
              jobs.filter((j) => !['ACKED', 'FAILED', 'CANCELLED'].includes(j.state)).length}
          </div>
        </div>
        <div className="p-4 rounded-2xl bg-[#FFFDF9] border border-[#E5DDD0]">
          <div className="text-xs text-[#6F6C7A]">Failed / Dead Letter</div>
          <div className="text-2xl font-mono-tech font-bold text-rose-700 mt-1">
            {stats?.failedCount ?? jobs.filter((j) => j.state === 'FAILED').length}
          </div>
        </div>
      </div>

      <div className="rounded-2xl bg-[#FFFDF9] border border-[#E5DDD0] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#E5DDD0] bg-[#FAF6F0] flex items-center justify-between">
          <span className="text-xs font-semibold uppercase tracking-wider text-[#6F6C7A]">
            Recent Delivery Jobs ({jobs.length})
          </span>
        </div>
        {jobs.length === 0 ? (
          <div className="p-8 text-center text-sm text-[#6F6C7A]">
            No fallback delivery jobs recorded yet.
          </div>
        ) : (
          <div className="divide-y divide-[#EFE8DC]">
            {jobs.slice(0, 25).map((job) => (
              <div
                key={job.id}
                className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-3 text-sm"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-mono-tech text-xs font-semibold text-[#16161D]">
                      {job.id}
                    </span>
                    <span className="px-2 py-0.5 rounded-md text-[11px] font-semibold bg-[#F2ECE2] text-[#464451]">
                      {job.priority || 'MEDIUM'}
                    </span>
                    <span className="inline-flex items-center gap-1 text-xs font-semibold text-[#B52A70]">
                      {job.state === 'ACKED' ? (
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                      ) : job.state === 'FAILED' ? (
                        <XCircle className="w-3.5 h-3.5 text-rose-600" />
                      ) : job.state === 'CANCELLED' ? (
                        <Ban className="w-3.5 h-3.5 text-slate-500" />
                      ) : (
                        <Clock className="w-3.5 h-3.5 text-amber-600" />
                      )}
                      {job.state}
                    </span>
                  </div>
                  <div className="text-xs text-[#6F6C7A] mt-0.5 truncate max-w-xl">
                    {job.title || job.summary || job.currentChannel || 'Multi-channel notification job'}
                  </div>
                </div>
                {!['ACKED', 'FAILED', 'CANCELLED'].includes(job.state) && (
                  <button
                    type="button"
                    onClick={() => void handleCancelJob(job.id)}
                    className="px-3 py-1.5 rounded-lg text-xs font-semibold border border-rose-200 text-rose-700 hover:bg-rose-50 flex items-center gap-1 cursor-pointer"
                  >
                    <AlertTriangle className="w-3 h-3" />
                    Cancel
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
