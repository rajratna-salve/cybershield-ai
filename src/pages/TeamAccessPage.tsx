import React, { useState, useEffect, useCallback } from 'react';
import {
  Users,
  ShieldCheck,
  Key,
  UserPlus,
  Lock,
  Check,
  X,
  AlertCircle,
  CheckCircle2,
  KeyRound,
  Trash2,
  Loader2,
  RefreshCw,
  Mail,
} from 'lucide-react';
import { api, ApiClientError } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { DemoNotice } from '../components/common/DemoNotice';
import { Modal } from '../components/common/Modal';
import { LoadingSpinner } from '../components/common/LoadingSpinner';
import { ErrorMessage } from '../components/common/ErrorMessage';
import { normalizeUserRole, type UserRole } from '../types';
import type { DemoEmailPreview, UserApiResponse } from '../types/api';

// Display-only email mapping for Team & Access UI (does not mutate backend records)
const DISPLAY_EMAIL_OVERRIDES: Record<string, string> = {
  rajratna: 'rajratna@gmail.com',
  analyst_marcus: 'shreyas@gmail.com',
  auditor_elena: 'tejas@gmail.com',
};

function getDisplayEmail(member: Pick<UserApiResponse, 'username' | 'email'>): string {
  return DISPLAY_EMAIL_OVERRIDES[member.username] ?? member.email;
}

export const TeamAccessPage: React.FC = () => {
  const { user: currentUser, role: currentRole, canManageUsers } = useAuth();
  const [activeTab, setActiveTab] = useState<'members' | 'matrix' | 'tokens'>('members');

  // Users data from backend
  const [users, setUsers] = useState<UserApiResponse[]>([]);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  // Status feedback
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  // Modals state
  const [isCreateModalOpen, setIsCreateModalOpen] = useState(false);
  const [isResetPasswordModalOpen, setIsResetPasswordModalOpen] = useState(false);
  const [selectedUserForReset, setSelectedUserForReset] = useState<UserApiResponse | null>(null);
  const [userToDelete, setUserToDelete] = useState<UserApiResponse | null>(null);
  const [isSubmittingDelete, setIsSubmittingDelete] = useState(false);
  const [selectedUserForEmail, setSelectedUserForEmail] = useState<UserApiResponse | null>(null);
  const [editEmailValue, setEditEmailValue] = useState('');
  const [isSubmittingEmail, setIsSubmittingEmail] = useState(false);
  const [sendingInviteUserId, setSendingInviteUserId] = useState<string | null>(null);
  const [demoInvitePreview, setDemoInvitePreview] = useState<DemoEmailPreview | null>(null);
  const [copiedInviteUrl, setCopiedInviteUrl] = useState(false);

  // Create User Form State
  const [newUsername, setNewUsername] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newFullName, setNewFullName] = useState('');
  const [newRole, setNewRole] = useState<UserRole>('security_analyst');
  const [isSubmittingCreate, setIsSubmittingCreate] = useState(false);

  // Reset Password Form State
  const [resetNewPassword, setResetNewPassword] = useState('');
  const [isSubmittingReset, setIsSubmittingReset] = useState(false);

  // Load users from backend
  const fetchUsers = useCallback(async () => {
    if (!canManageUsers) {
      // Non-admins don't have permission to query /api/users
      setIsLoading(false);
      return;
    }

    setIsLoading(true);
    setError(null);
    try {
      const data = await api.getUsers();
      setUsers(data);
    } catch (err: unknown) {
      const msg = err instanceof ApiClientError ? err.message : 'Failed to fetch user directory from backend.';
      setError(msg);
    } finally {
      setIsLoading(false);
    }
  }, [canManageUsers]);

  useEffect(() => {
    fetchUsers();
  }, [fetchUsers]);

  const showSuccess = (msg: string) => {
    setSuccessMessage(msg);
    setActionError(null);
    setTimeout(() => setSuccessMessage(null), 5000);
  };

  const showError = (msg: string) => {
    setActionError(msg);
    setTimeout(() => setActionError(null), 6000);
  };

  // Handle role modification
  const handleRoleChange = async (userId: string, targetRole: UserRole) => {
    try {
      const updated = await api.updateUser(userId, { role: targetRole });
      setUsers((prev) => prev.map((u) => (u.id === userId ? updated : u)));
      showSuccess(`Role for '${updated.username}' updated to ${targetRole.toUpperCase()} in SQLite database.`);
    } catch (err: unknown) {
      const msg = err instanceof ApiClientError ? err.message : 'Failed to update user role.';
      showError(msg);
    }
  };

  // Handle active status toggle
  const handleToggleActive = async (targetUser: UserApiResponse) => {
    const nextActive = !targetUser.is_active;
    try {
      const updated = await api.updateUser(targetUser.id, { is_active: nextActive });
      setUsers((prev) => prev.map((u) => (u.id === targetUser.id ? updated : u)));
      showSuccess(`Account '${targetUser.username}' has been ${nextActive ? 'activated' : 'deactivated'}.`);
    } catch (err: unknown) {
      const msg = err instanceof ApiClientError ? err.message : 'Failed to update account active status.';
      showError(msg);
    }
  };

  // Handle create user
  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newUsername.trim() || !newEmail.trim() || !newPassword.trim()) return;

    setIsSubmittingCreate(true);
    setActionError(null);

    try {
      const created = await api.createUser({
        username: newUsername.trim(),
        email: newEmail.trim(),
        password: newPassword,
        full_name: newFullName.trim() || 'SOC Personnel',
        role: newRole,
        is_active: true,
      });

      setUsers((prev) => [created, ...prev]);
      showSuccess(`User '${created.username}' created successfully as ${newRole.toUpperCase()}.`);
      setNewUsername('');
      setNewEmail('');
      setNewPassword('');
      setNewFullName('');
      setNewRole('security_analyst');
      setIsCreateModalOpen(false);
    } catch (err: unknown) {
      const msg = err instanceof ApiClientError ? err.message : 'Failed to provision user.';
      showError(msg);
    } finally {
      setIsSubmittingCreate(false);
    }
  };

  // Handle password reset
  const handleExecutePasswordReset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedUserForReset || !resetNewPassword.trim()) return;

    setIsSubmittingReset(true);
    setActionError(null);

    try {
      await api.resetUserPassword(selectedUserForReset.id, {
        new_password: resetNewPassword,
      });
      showSuccess(`Password for user '${selectedUserForReset.username}' has been safely reset.`);
      setResetNewPassword('');
      setSelectedUserForReset(null);
      setIsResetPasswordModalOpen(false);
    } catch (err: unknown) {
      const msg = err instanceof ApiClientError ? err.message : 'Failed to reset password.';
      showError(msg);
    } finally {
      setIsSubmittingReset(false);
    }
  };

  // Handle user deletion (opens themed confirmation modal)
  const handleDeleteUser = (targetUser: UserApiResponse) => {
    setUserToDelete(targetUser);
  };

  const confirmDeleteUser = async () => {
    if (!userToDelete) return;
    setIsSubmittingDelete(true);
    try {
      await api.deleteUser(userToDelete.id);
      setUsers((prev) => prev.filter((u) => u.id !== userToDelete.id));
      showSuccess(`User '${userToDelete.username}' deleted successfully.`);
      setUserToDelete(null);
    } catch (err: unknown) {
      const msg = err instanceof ApiClientError ? err.message : 'Failed to delete user.';
      showError(msg);
    } finally {
      setIsSubmittingDelete(false);
    }
  };

  // Handle admin email update
  const handleUpdateEmail = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedUserForEmail || !editEmailValue.trim()) return;
    setIsSubmittingEmail(true);
    setActionError(null);
    try {
      const updated = await api.updateUser(selectedUserForEmail.id, {
        email: editEmailValue.trim().toLowerCase(),
      });
      setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
      showSuccess(`Email updated to '${updated.email}' for '${updated.username}'.`);
      setSelectedUserForEmail(null);
      setEditEmailValue('');
    } catch (err: unknown) {
      const msg = err instanceof ApiClientError ? err.message : 'Failed to update email address.';
      showError(msg);
    } finally {
      setIsSubmittingEmail(false);
    }
  };

  // Handle sending invitation email (or Demo Email Mode preview)
  const handleSendInvite = async (targetUser: UserApiResponse) => {
    setSendingInviteUserId(targetUser.id);
    setActionError(null);
    setCopiedInviteUrl(false);
    try {
      const res = await api.sendUserInvitation(targetUser.id);
      if (res.demo_mode && res.demo_email) {
        setDemoInvitePreview({
          ...res.demo_email,
          to_email: getDisplayEmail(targetUser),
        });
        showSuccess(res.message);
      } else {
        showSuccess(res.message);
      }
    } catch (err: unknown) {
      const msg =
        err instanceof ApiClientError
          ? err.message
          : 'Failed to send invitation email.';
      showError(msg);
    } finally {
      setSendingInviteUserId(null);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <DemoNotice customMessage="Role-Based Access Control (RBAC): Enforces permissions for Admin, Security Analyst, and Viewer tiers." />

      {/* Action Notification Banners */}
      {successMessage && (
        <div
          role="status"
          style={{
            padding: '0.75rem 1rem',
            backgroundColor: 'var(--color-success-bg)',
            border: '1px solid var(--color-success-border)',
            borderRadius: 'var(--radius-md)',
            color: 'var(--color-success)',
            fontSize: '0.85rem',
            display: 'flex',
            alignItems: 'center',
            gap: '0.5rem',
          }}
        >
          <CheckCircle2 size={16} />
          <span>{successMessage}</span>
        </div>
      )}

      {actionError && (
        <div
          role="alert"
          style={{
            padding: '0.75rem 1rem',
            backgroundColor: 'var(--color-danger-bg)',
            border: '1px solid var(--color-danger-border)',
            borderRadius: 'var(--radius-md)',
            color: 'var(--color-danger-text)',
            fontSize: '0.85rem',
            display: 'flex',
            alignItems: 'center',
            gap: '0.5rem',
          }}
        >
          <AlertCircle size={16} />
          <span>{actionError}</span>
        </div>
      )}

      {/* Tabs */}
      <div className="card" style={{ padding: '0.5rem 1.25rem' }}>
        <div className="tabs" style={{ margin: 0, border: 'none' }}>
          <button
            onClick={() => setActiveTab('members')}
            className={`tab-btn ${activeTab === 'members' ? 'active' : ''}`}
          >
            <Users size={16} />
            <span>SOC User Directory {canManageUsers ? `(${users.length})` : ''}</span>
          </button>
          <button
            onClick={() => setActiveTab('matrix')}
            className={`tab-btn ${activeTab === 'matrix' ? 'active' : ''}`}
          >
            <Lock size={16} />
            <span>RBAC Permission Matrix</span>
          </button>
          <button
            onClick={() => setActiveTab('tokens')}
            className={`tab-btn ${activeTab === 'tokens' ? 'active' : ''}`}
          >
            <Key size={16} />
            <span>API Service Tokens</span>
          </button>
        </div>
      </div>

      {/* Tab 1: SOC Team Members / User Administration */}
      {activeTab === 'members' && (
        <div className="card">
          <div className="card-header">
            <div>
              <div className="card-title">
                <Users size={18} color="var(--color-primary)" />
                <span>Security Operations Center Personnel Directory</span>
              </div>
              <div className="card-subtitle">
                {canManageUsers
                  ? 'Manage operator accounts, assign RBAC role tiers, and configure authentication statuses'
                  : 'Authorized personnel and role tiers registered in CyberShield AI'}
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              {canManageUsers && (
                <>
                  <button
                    onClick={fetchUsers}
                    className="btn btn-secondary btn-sm"
                    title="Refresh user directory from SQLite"
                    disabled={isLoading}
                  >
                    <RefreshCw size={13} className={isLoading ? 'spin' : ''} />
                    <span>Refresh</span>
                  </button>
                  <button
                    onClick={() => setIsCreateModalOpen(true)}
                    className="btn btn-primary btn-sm"
                  >
                    <UserPlus size={14} />
                    <span>Provision User</span>
                  </button>
                </>
              )}
            </div>
          </div>

          {!canManageUsers && (
            <div
              style={{
                margin: '1rem 1.25rem',
                padding: '0.85rem 1rem',
                backgroundColor: 'var(--bg-secondary)',
                border: '1px solid var(--border-color)',
                borderRadius: 'var(--radius-md)',
                display: 'flex',
                alignItems: 'center',
                gap: '0.75rem',
                fontSize: '0.825rem',
                color: 'var(--text-secondary)',
              }}
            >
              <Lock size={16} color="var(--color-primary)" />
              <div>
                <strong>Administrator Access Required:</strong> User management actions (creating users, changing roles, activating/deactivating accounts) are restricted to SOC Administrators. Your current role is <strong>{currentRole.toUpperCase()}</strong>.
              </div>
            </div>
          )}

          {canManageUsers && isLoading && (
            <LoadingSpinner message="Loading registered users from /api/users..." />
          )}

          {canManageUsers && !isLoading && error && (
            <ErrorMessage
              title="Unable to Load Users"
              message={error}
              onRetry={fetchUsers}
            />
          )}

          {canManageUsers && !isLoading && !error && users.length === 0 && (
            <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
              No user accounts found in database.
            </div>
          )}

          {canManageUsers && !isLoading && !error && users.length > 0 && (
            <div className="table-container">
              <table className="table">
                <thead>
                  <tr>
                    <th>User Identity</th>
                    <th>Current Role</th>
                    <th>Status</th>
                    <th>Created</th>
                    <th>Last Active</th>
                    <th style={{ textAlign: 'right' }}>Administrative Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((member) => {
                    const normalizedRole = normalizeUserRole(member.role);
                    const isSelf = member.id === currentUser?.id;

                    return (
                      <tr key={member.id}>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
                            <div
                              style={{
                                width: '32px',
                                height: '32px',
                                borderRadius: '50%',
                                backgroundColor:
                                  normalizedRole === 'admin'
                                    ? 'var(--accent-indigo-bg)'
                                    : normalizedRole === 'security_analyst'
                                    ? 'var(--color-primary-light)'
                                    : 'var(--bg-hover)',
                                color:
                                  normalizedRole === 'admin'
                                    ? 'var(--accent-indigo)'
                                    : normalizedRole === 'security_analyst'
                                    ? 'var(--color-primary)'
                                    : 'var(--text-secondary)',
                                display: 'flex',
                                alignItems: 'center',
                                justifyContent: 'center',
                                fontWeight: 700,
                                fontSize: '0.75rem',
                                border:
                                  normalizedRole === 'admin'
                                    ? '1px solid var(--accent-indigo-border)'
                                    : normalizedRole === 'security_analyst'
                                    ? '1px solid var(--color-primary-border)'
                                    : '1px solid var(--border-hover)',
                              }}
                            >
                              {member.username.charAt(0).toUpperCase()}
                            </div>
                            <div>
                              <div style={{ fontWeight: 600, fontSize: '0.85rem' }}>
                                {member.full_name || member.username}
                                {isSelf && (
                                  <span
                                    style={{
                                      marginLeft: '0.4rem',
                                      fontSize: '0.65rem',
                                      backgroundColor: 'var(--color-info-bg)',
                                      color: 'var(--color-primary)',
                                      padding: '0.1rem 0.35rem',
                                      borderRadius: 'var(--radius-sm)',
                                      fontWeight: 700,
                                    }}
                                  >
                                    YOU
                                  </span>
                                )}
                              </div>
                              <div style={{ fontSize: '0.725rem', color: 'var(--text-muted)' }}>
                                @{member.username} · {getDisplayEmail(member)}
                              </div>
                            </div>
                          </div>
                        </td>

                        {/* Role Selector */}
                        <td>
                          <select
                            className="select"
                            value={normalizedRole}
                            onChange={(e) => handleRoleChange(member.id, e.target.value as UserRole)}
                            style={{
                              fontSize: '0.75rem',
                              padding: '0.25rem 0.5rem',
                              borderRadius: 'var(--radius-sm)',
                              fontWeight: 600,
                              width: '150px',
                              backgroundColor:
                                normalizedRole === 'admin'
                                  ? 'var(--accent-indigo-bg)'
                                  : normalizedRole === 'security_analyst'
                                  ? 'var(--color-primary-light)'
                                  : 'var(--bg-secondary)',
                              color:
                                normalizedRole === 'admin'
                                  ? 'var(--accent-indigo)'
                                  : normalizedRole === 'security_analyst'
                                  ? 'var(--color-info-text)'
                                  : 'var(--text-secondary)',
                              border:
                                normalizedRole === 'admin'
                                  ? '1px solid var(--accent-indigo-border)'
                                  : normalizedRole === 'security_analyst'
                                  ? '1px solid var(--color-primary-border)'
                                  : '1px solid var(--border-color)',
                            }}
                          >
                            <option value="admin">Administrator</option>
                            <option value="security_analyst">Security Analyst</option>
                            <option value="viewer">Viewer (Read-Only)</option>
                          </select>
                        </td>

                        {/* Status */}
                        <td>
                          <span
                            style={{
                              fontSize: '0.725rem',
                              fontWeight: 600,
                              padding: '0.15rem 0.45rem',
                              borderRadius: 'var(--radius-sm)',
                              backgroundColor: member.is_active ? 'var(--color-success-bg)' : 'var(--bg-hover)',
                              color: member.is_active ? 'var(--color-success)' : 'var(--text-muted)',
                              border: member.is_active ? '1px solid var(--color-success-border)' : '1px solid var(--border-color)',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '0.25rem',
                            }}
                          >
                            ● {member.is_active ? 'ACTIVE' : 'DEACTIVATED'}
                          </span>
                        </td>

                        <td style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                          {member.created_at ? member.created_at.substring(0, 10) : '—'}
                        </td>

                        <td style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                          {member.last_login_at
                            ? member.last_login_at.replace('T', ' ').substring(0, 16)
                            : 'Never logged in'}
                        </td>

                        {/* Actions */}
                        <td style={{ textAlign: 'right' }}>
                          <div style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                            <button
                              type="button"
                              onClick={() => {
                                setSelectedUserForEmail(member);
                                setEditEmailValue(member.email);
                              }}
                              className="btn btn-secondary btn-sm"
                              title="Update user email address"
                              style={{ fontSize: '0.725rem', padding: '0.2rem 0.5rem' }}
                            >
                              <Mail size={12} />
                              <span>Edit Email</span>
                            </button>

                            <button
                              type="button"
                              onClick={() => void handleSendInvite(member)}
                              disabled={sendingInviteUserId === member.id}
                              className="btn btn-secondary btn-sm"
                              title="Send single-use account invitation email"
                              style={{ fontSize: '0.725rem', padding: '0.2rem 0.5rem' }}
                            >
                              {sendingInviteUserId === member.id ? (
                                <Loader2 size={12} className="spin" />
                              ) : (
                                <Mail size={12} />
                              )}
                              <span>{sendingInviteUserId === member.id ? 'Sending...' : 'Send Invite'}</span>
                            </button>

                            <button
                              type="button"
                              onClick={() => {
                                setSelectedUserForReset(member);
                                setResetNewPassword('');
                                setIsResetPasswordModalOpen(true);
                              }}
                              className="btn btn-secondary btn-sm"
                              title="Reset user credentials"
                              style={{ fontSize: '0.725rem', padding: '0.2rem 0.5rem' }}
                            >
                              <KeyRound size={12} />
                              <span>Reset Pwd</span>
                            </button>

                            <button
                              onClick={() => handleToggleActive(member)}
                              className={`btn btn-sm ${member.is_active ? 'btn-ghost' : 'btn-secondary'}`}
                              style={{
                                fontSize: '0.725rem',
                                padding: '0.2rem 0.5rem',
                                color: member.is_active ? 'var(--color-danger)' : 'var(--color-success)',
                              }}
                            >
                              {member.is_active ? 'Deactivate' : 'Activate'}
                            </button>

                            <button
                              onClick={() => handleDeleteUser(member)}
                              className="btn btn-ghost btn-sm"
                              title="Delete user"
                              style={{
                                color: 'var(--color-danger)',
                                padding: '0.25rem',
                              }}
                            >
                              <Trash2 size={13} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Tab 2: Permission Matrix */}
      {activeTab === 'matrix' && (
        <div className="card">
          <div className="card-header">
            <div>
              <div className="card-title">
                <Lock size={18} color="var(--color-primary)" />
                <span>RBAC Privilege Tier Matrix (Enforced On Server)</span>
              </div>
              <div className="card-subtitle">
                Explicit server-enforced role permissions across CyberShield AI endpoints
              </div>
            </div>
          </div>

          <div className="table-container">
            <table className="table">
              <thead>
                <tr>
                  <th>Platform Capability / Resource</th>
                  <th>API Endpoint</th>
                  <th style={{ textAlign: 'center' }}>Viewer</th>
                  <th style={{ textAlign: 'center' }}>Security Analyst</th>
                  <th style={{ textAlign: 'center' }}>Administrator</th>
                </tr>
              </thead>
              <tbody>
                {[
                  {
                    name: 'Read Security Events & Ingestion Telemetry',
                    endpoint: 'GET /api/events',
                    viewer: true,
                    analyst: true,
                    admin: true,
                  },
                  {
                    name: 'View Incidents & Forensic Notes History',
                    endpoint: 'GET /api/incidents',
                    viewer: true,
                    analyst: true,
                    admin: true,
                  },
                  {
                    name: 'Read Deterministic Detection Rules',
                    endpoint: 'GET /api/detection-rules',
                    viewer: true,
                    analyst: true,
                    admin: true,
                  },
                  {
                    name: 'Triage Incident Lifecycle Status',
                    endpoint: 'PATCH /api/incidents/{id}/status',
                    viewer: false,
                    analyst: true,
                    admin: true,
                  },
                  {
                    name: 'Document Forensic Investigation Notes',
                    endpoint: 'POST /api/incidents/{id}/notes',
                    viewer: false,
                    analyst: true,
                    admin: true,
                  },
                  {
                    name: 'Access Cryptographic Audit Logs',
                    endpoint: 'GET /api/audit-logs',
                    viewer: false,
                    analyst: true,
                    admin: true,
                  },
                  {
                    name: 'Manage Detection Rules (Create / Toggle)',
                    endpoint: 'POST, PATCH /api/detection-rules',
                    viewer: false,
                    analyst: false,
                    admin: true,
                  },
                  {
                    name: 'User Administration & Role Assignment',
                    endpoint: 'GET, POST, PATCH /api/users',
                    viewer: false,
                    analyst: false,
                    admin: true,
                  },
                  {
                    name: 'Account Deactivation & Password Reset',
                    endpoint: 'PATCH, POST /api/users/{id}/*',
                    viewer: false,
                    analyst: false,
                    admin: true,
                  },
                ].map((row, idx) => (
                  <tr key={idx}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{row.name}</div>
                    </td>
                    <td>
                      <code style={{ fontSize: '0.725rem' }}>{row.endpoint}</code>
                    </td>
                    <td style={{ textAlign: 'center' }}>
                      {row.viewer ? (
                        <Check size={16} color="var(--color-success)" style={{ display: 'inline' }} />
                      ) : (
                        <X size={16} color="var(--text-muted)" style={{ display: 'inline' }} />
                      )}
                    </td>
                    <td style={{ textAlign: 'center' }}>
                      {row.analyst ? (
                        <Check size={16} color="var(--color-success)" style={{ display: 'inline' }} />
                      ) : (
                        <X size={16} color="var(--text-muted)" style={{ display: 'inline' }} />
                      )}
                    </td>
                    <td style={{ textAlign: 'center' }}>
                      {row.admin ? (
                        <Check size={16} color="var(--color-success)" style={{ display: 'inline' }} />
                      ) : (
                        <X size={16} color="var(--text-muted)" style={{ display: 'inline' }} />
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Tab 3: API Service Tokens */}
      {activeTab === 'tokens' && (
        <div className="card">
          <div className="card-header">
            <div>
              <div className="card-title">
                <Key size={18} color="var(--color-primary)" />
                <span>Programmatic Ingestion & Service Tokens</span>
              </div>
              <div className="card-subtitle">
                Scoped JWT bearer credentials for automated ingestion agents and sensor daemons
              </div>
            </div>
          </div>

          <div style={{ padding: '1.25rem' }}>
            <div
              style={{
                backgroundColor: 'var(--bg-secondary)',
                padding: '1.25rem',
                borderRadius: 'var(--radius-md)',
                border: '1px solid var(--border-color)',
                display: 'flex',
                flexDirection: 'column',
                gap: '0.75rem',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontWeight: 600 }}>
                <ShieldCheck size={18} color="var(--color-success)" />
                <span>JWT Authentication Protocol Active</span>
              </div>
              <p style={{ margin: 0, fontSize: '0.825rem', color: 'var(--text-secondary)' }}>
                Tokens use <strong>HS256</strong> cryptographically signed claims with a 24-hour expiration window. Logouts blacklist token JTIs in SQLite table <code>revoked_tokens</code> to guarantee immediate session termination.
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Modal: Provision / Create New User */}
      <Modal
        isOpen={isCreateModalOpen}
        onClose={() => setIsCreateModalOpen(false)}
        title="Provision New SOC User Account"
        subtitle="Create an authorized identity with a designated RBAC permission tier"
      >
        <form onSubmit={handleCreateUser} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div>
            <label style={{ display: 'block', fontSize: '0.8rem', fontWeight: 600, marginBottom: '0.35rem' }}>
              Username identifier *
            </label>
            <input
              type="text"
              className="input"
              required
              placeholder="e.g. analyst_sarah"
              value={newUsername}
              onChange={(e) => setNewUsername(e.target.value)}
              disabled={isSubmittingCreate}
            />
          </div>

          <div>
            <label style={{ display: 'block', fontSize: '0.8rem', fontWeight: 600, marginBottom: '0.35rem' }}>
              Full Name
            </label>
            <input
              type="text"
              className="input"
              placeholder="e.g. Sarah Connor"
              value={newFullName}
              onChange={(e) => setNewFullName(e.target.value)}
              disabled={isSubmittingCreate}
            />
          </div>

          <div>
            <label style={{ display: 'block', fontSize: '0.8rem', fontWeight: 600, marginBottom: '0.35rem' }}>
              Email Address *
            </label>
            <input
              type="email"
              className="input"
              required
              placeholder="sarah@cybershield.local"
              value={newEmail}
              onChange={(e) => setNewEmail(e.target.value)}
              disabled={isSubmittingCreate}
            />
          </div>

          <div>
            <label style={{ display: 'block', fontSize: '0.8rem', fontWeight: 600, marginBottom: '0.35rem' }}>
              Initial Password * (min 8 characters)
            </label>
            <input
              type="password"
              className="input"
              required
              minLength={8}
              placeholder="••••••••••••"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              disabled={isSubmittingCreate}
            />
          </div>

          <div>
            <label style={{ display: 'block', fontSize: '0.8rem', fontWeight: 600, marginBottom: '0.35rem' }}>
              RBAC Role Tier *
            </label>
            <select
              className="select"
              value={newRole}
              onChange={(e) => setNewRole(e.target.value as UserRole)}
              disabled={isSubmittingCreate}
            >
              <option value="security_analyst">Security Analyst (Triage & Notes)</option>
              <option value="viewer">Viewer (Read-Only Access)</option>
              <option value="admin">Administrator (Full Administrative Control)</option>
            </select>
          </div>

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setIsCreateModalOpen(false)}
              disabled={isSubmittingCreate}
            >
              Cancel
            </button>
            <button
              type="submit"
              className="btn btn-primary btn-sm"
              disabled={isSubmittingCreate || !newUsername.trim() || !newEmail.trim() || !newPassword.trim()}
            >
              {isSubmittingCreate ? (
                <>
                  <Loader2 size={14} className="spin" />
                  <span>Provisioning...</span>
                </>
              ) : (
                'Create User'
              )}
            </button>
          </div>
        </form>
      </Modal>

      {/* Modal: Reset User Password */}
      <Modal
        isOpen={isResetPasswordModalOpen}
        onClose={() => {
          setIsResetPasswordModalOpen(false);
          setSelectedUserForReset(null);
        }}
        title={`Reset Password: @${selectedUserForReset?.username || ''}`}
        subtitle="Safely update credentials without exposing or transmitting plaintext secrets"
      >
        <form onSubmit={handleExecutePasswordReset} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div>
            <label style={{ display: 'block', fontSize: '0.8rem', fontWeight: 600, marginBottom: '0.35rem' }}>
              New Master Password * (min 8 characters)
            </label>
            <input
              type="password"
              className="input"
              required
              minLength={8}
              placeholder="Enter new secure password"
              value={resetNewPassword}
              onChange={(e) => setResetNewPassword(e.target.value)}
              disabled={isSubmittingReset}
            />
          </div>

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setIsResetPasswordModalOpen(false)}
              disabled={isSubmittingReset}
            >
              Cancel
            </button>
            <button
              type="submit"
              className="btn btn-primary btn-sm"
              disabled={isSubmittingReset || resetNewPassword.length < 8}
            >
              {isSubmittingReset ? (
                <>
                  <Loader2 size={14} className="spin" />
                  <span>Resetting...</span>
                </>
              ) : (
                'Confirm Password Reset'
              )}
            </button>
          </div>
        </form>
      </Modal>

      {/* Demo Invitation Email Preview Modal */}
      {demoInvitePreview && (
        <Modal
          isOpen={true}
          onClose={() => setDemoInvitePreview(null)}
          title="Demo Mode — Invitation Email Preview"
          subtitle="Demo Mode — No email was actually sent."
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
            <div
              role="status"
              style={{
                padding: '0.65rem 0.85rem',
                backgroundColor: 'var(--color-warning-bg)',
                border: '1px solid var(--color-warning-border)',
                borderRadius: 'var(--radius-sm)',
                color: 'var(--color-warning-text)',
                fontSize: '0.8rem',
                fontWeight: 700,
              }}
            >
              {demoInvitePreview.notice}
            </div>
            <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
              <div><strong>To:</strong> {demoInvitePreview.to_email}</div>
              <div><strong>Subject:</strong> {demoInvitePreview.subject}</div>
            </div>
            <pre
              style={{
                margin: 0,
                padding: '0.75rem',
                backgroundColor: 'var(--bg-secondary)',
                border: '1px solid var(--border-color)',
                borderRadius: 'var(--radius-sm)',
                fontSize: '0.75rem',
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-word',
                maxHeight: '220px',
                overflowY: 'auto',
                color: 'var(--text-main)',
              }}
            >
              {demoInvitePreview.body}
            </pre>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(demoInvitePreview.action_url);
                    setCopiedInviteUrl(true);
                  } catch {
                    setCopiedInviteUrl(false);
                  }
                }}
              >
                {copiedInviteUrl ? 'Copied Link' : 'Copy Invite Link'}
              </button>
              <a
                href={demoInvitePreview.action_url}
                target="_blank"
                rel="noopener noreferrer"
                className="btn btn-primary btn-sm"
              >
                Open Setup Link
              </a>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setDemoInvitePreview(null)}
              >
                Close
              </button>
            </div>
          </div>
        </Modal>
      )}

      {/* Edit User Email Modal */}
      <Modal
        isOpen={Boolean(selectedUserForEmail)}
        onClose={() => !isSubmittingEmail && setSelectedUserForEmail(null)}
        title={`Update Email: ${selectedUserForEmail?.full_name || selectedUserForEmail?.username || ''}`}
        subtitle="Changes are normalized to lowercase and validated for uniqueness."
      >
        <form onSubmit={handleUpdateEmail} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div>
            <label htmlFor="edit-user-email" style={{ display: 'block', fontSize: '0.8rem', fontWeight: 600, marginBottom: '0.35rem' }}>
              Email Address *
            </label>
            <input
              id="edit-user-email"
              type="email"
              className="input"
              required
              placeholder="name@example.com"
              value={editEmailValue}
              onChange={(e) => setEditEmailValue(e.target.value)}
              disabled={isSubmittingEmail}
            />
          </div>
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setSelectedUserForEmail(null)}
              disabled={isSubmittingEmail}
            >
              Cancel
            </button>
            <button
              type="submit"
              className="btn btn-primary btn-sm"
              disabled={isSubmittingEmail || !editEmailValue.trim()}
            >
              {isSubmittingEmail ? (
                <>
                  <Loader2 size={14} className="spin" />
                  <span>Saving...</span>
                </>
              ) : (
                'Save Email'
              )}
            </button>
          </div>
        </form>
      </Modal>

      {/* Delete User Confirmation Modal */}
      <Modal
        isOpen={Boolean(userToDelete)}
        onClose={() => !isSubmittingDelete && setUserToDelete(null)}
        title="Confirm Account Deletion"
        subtitle="This action permanently removes the user account from the SQLite database."
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <p style={{ margin: 0, fontSize: '0.85rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
            Are you sure you want to permanently delete user account{' '}
            <strong style={{ color: 'var(--text-main)' }}>@{userToDelete?.username}</strong>?
          </p>
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setUserToDelete(null)}
              disabled={isSubmittingDelete}
            >
              Cancel
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => void confirmDeleteUser()}
              disabled={isSubmittingDelete}
              style={{
                backgroundColor: 'var(--color-danger)',
                color: '#FFFFFF',
                borderColor: 'var(--color-danger)',
              }}
            >
              {isSubmittingDelete ? (
                <>
                  <Loader2 size={14} className="spin" />
                  <span>Deleting...</span>
                </>
              ) : (
                'Delete Account'
              )}
            </button>
          </div>
        </div>
      </Modal>
    </div>
  );
};
