import React, { useState } from 'react';
import {
  ShieldAlert,
  Lock,
  User,
  Mail,
  Eye,
  EyeOff,
  AlertCircle,
  Loader2,
  CheckCircle2,
  KeyRound,
  ArrowLeft,
} from 'lucide-react';
import { api } from '../api/client';
import { useAuth } from '../context/AuthContext';
import type { DemoEmailPreview } from '../types/api';

type AuthViewMode = 'login' | 'forgot-password' | 'reset-password' | 'accept-invite';

function readInitialAuthParams(): { mode: AuthViewMode; token: string } {
  if (typeof window === 'undefined') {
    return { mode: 'login', token: '' };
  }
  const params = new URLSearchParams(window.location.search);
  const rawMode = params.get('mode');
  const rawToken = params.get('token') || '';
  if ((rawMode === 'reset-password' || rawMode === 'accept-invite') && rawToken) {
    return { mode: rawMode, token: rawToken };
  }
  return { mode: 'login', token: '' };
}

export const LoginPage: React.FC = () => {
  const { login, authError, clearAuthError } = useAuth();
  const initialParams = readInitialAuthParams();

  const [mode, setMode] = useState<AuthViewMode>(initialParams.mode);
  const [actionToken, setActionToken] = useState<string>(initialParams.token);

  // Login state
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  // Forgot password state
  const [resetEmail, setResetEmail] = useState('');
  const [demoEmailPreview, setDemoEmailPreview] = useState<DemoEmailPreview | null>(null);

  // Reset / accept-invite state
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [inviteFullName, setInviteFullName] = useState('');

  const [isSubmitting, setIsSubmitting] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const switchMode = (nextMode: AuthViewMode) => {
    setMode(nextMode);
    setLocalError(null);
    setStatusMessage(null);
    setDemoEmailPreview(null);
    clearAuthError();
    if (nextMode === 'login' && typeof window !== 'undefined' && window.location.search) {
      window.history.replaceState({}, document.title, window.location.pathname);
      setActionToken('');
    }
  };

  const handleLoginSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    setStatusMessage(null);
    clearAuthError();

    const cleanUser = username.trim();
    if (!cleanUser || !password) {
      setLocalError('Please enter both username and password.');
      return;
    }

    setIsSubmitting(true);
    try {
      await login(cleanUser, password);
    } catch (err: unknown) {
      if (err instanceof Error) {
        setLocalError(err.message);
      }
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleForgotPasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    setStatusMessage(null);

    const cleanEmail = resetEmail.trim().toLowerCase();
    if (!cleanEmail || !cleanEmail.includes('@')) {
      setLocalError('Please enter a valid email address.');
      return;
    }

    setIsSubmitting(true);
    setDemoEmailPreview(null);
    try {
      const res = await api.forgotPassword({ email: cleanEmail });
      setStatusMessage(res.message);
      if (res.demo_mode && res.demo_email) {
        setDemoEmailPreview(res.demo_email);
      }
    } catch (err: unknown) {
      setLocalError(
        err instanceof Error ? err.message : 'Unable to send password reset email.'
      );
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleSetPasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    setStatusMessage(null);

    if (!actionToken.trim()) {
      setLocalError('Missing or invalid action token.');
      return;
    }
    if (newPassword.length < 8) {
      setLocalError('Password must be at least 8 characters long.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setLocalError('Passwords do not match.');
      return;
    }

    setIsSubmitting(true);
    try {
      const res =
        mode === 'accept-invite'
          ? await api.acceptInvite({
              token: actionToken.trim(),
              password: newPassword,
              full_name: inviteFullName.trim() || undefined,
            })
          : await api.resetPasswordWithToken({
              token: actionToken.trim(),
              new_password: newPassword,
            });
      setStatusMessage(res.message);
      setNewPassword('');
      setConfirmPassword('');
      setPassword('');
    } catch (err: unknown) {
      setLocalError(
        err instanceof Error ? err.message : 'Unable to complete password setup.'
      );
    } finally {
      setIsSubmitting(false);
    }
  };

  const displayedError = localError || (mode === 'login' ? authError : null);

  const headingByMode: Record<AuthViewMode, { title: string; subtitle: string }> = {
    login: {
      title: 'CyberShield AI',
      subtitle: 'Enterprise SIEM & SOC Threat Detection Platform',
    },
    'forgot-password': {
      title: 'Reset Password',
      subtitle: 'Enter your registered email address to receive a single-use reset link.',
    },
    'reset-password': {
      title: 'Choose New Password',
      subtitle: 'Set a new password to regain access. Existing sessions will be signed out.',
    },
    'accept-invite': {
      title: 'Accept Invitation',
      subtitle: 'Set your personal password to activate your CyberShield AI account.',
    },
  };

  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        backgroundColor: 'var(--bg-secondary)',
        padding: '1.5rem',
      }}
    >
      <div
        className="card"
        style={{
          width: '100%',
          maxWidth: '440px',
          padding: '2.25rem',
          boxShadow: 'var(--shadow-lg)',
          borderRadius: 'var(--radius-lg)',
          border: '1px solid var(--border-color)',
          backgroundColor: 'var(--bg-main)',
        }}
      >
        {/* Brand Header */}
        <div style={{ textAlign: 'center', marginBottom: '1.75rem' }}>
          <div
            style={{
              width: '56px',
              height: '56px',
              borderRadius: 'var(--radius-md)',
              backgroundColor: 'var(--color-primary-light)',
              border: '1px solid var(--color-primary-border)',
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: 'var(--color-primary)',
              marginBottom: '1rem',
              boxShadow: 'var(--shadow-sm)',
            }}
          >
            <ShieldAlert size={30} />
          </div>
          <h1
            style={{
              fontSize: '1.45rem',
              fontWeight: 800,
              color: 'var(--text-main)',
              margin: '0 0 0.35rem 0',
              letterSpacing: '-0.02em',
            }}
          >
            {headingByMode[mode].title}
          </h1>
          <p
            style={{
              fontSize: '0.825rem',
              color: 'var(--text-secondary)',
              margin: 0,
              lineHeight: 1.4,
            }}
          >
            {headingByMode[mode].subtitle}
          </p>
        </div>

        {/* Success Banner */}
        {statusMessage && (
          <div
            role="status"
            style={{
              padding: '0.75rem 1rem',
              backgroundColor: 'var(--color-success-bg)',
              border: '1px solid var(--color-success-border)',
              borderRadius: 'var(--radius-md)',
              color: 'var(--color-success-text)',
              fontSize: '0.825rem',
              display: 'flex',
              alignItems: 'center',
              gap: '0.5rem',
              marginBottom: '1.25rem',
            }}
          >
            <CheckCircle2 size={16} style={{ flexShrink: 0 }} />
            <span>{statusMessage}</span>
          </div>
        )}

        {/* Demo Email Mode Preview */}
        {demoEmailPreview && (
          <div
            role="region"
            aria-label="Demo Email Preview"
            style={{
              padding: '0.9rem 1rem',
              backgroundColor: 'var(--color-warning-bg)',
              border: '1px solid var(--color-warning-border)',
              borderRadius: 'var(--radius-md)',
              color: 'var(--text-main)',
              fontSize: '0.8rem',
              display: 'flex',
              flexDirection: 'column',
              gap: '0.55rem',
              marginBottom: '1.25rem',
            }}
          >
            <div style={{ fontWeight: 700, color: 'var(--color-warning-text)' }}>
              {demoEmailPreview.notice}
            </div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
              <strong>To:</strong> {demoEmailPreview.to_email}
              <br />
              <strong>Subject:</strong> {demoEmailPreview.subject}
            </div>
            <pre
              style={{
                margin: 0,
                padding: '0.6rem',
                backgroundColor: 'var(--bg-main)',
                border: '1px solid var(--border-color)',
                borderRadius: 'var(--radius-sm)',
                fontSize: '0.72rem',
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-word',
                maxHeight: '140px',
                overflowY: 'auto',
              }}
            >
              {demoEmailPreview.body}
            </pre>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => {
                try {
                  const parsed = new URL(demoEmailPreview.action_url);
                  const token = parsed.searchParams.get('token') || '';
                  if (token) {
                    setActionToken(token);
                    setDemoEmailPreview(null);
                    setStatusMessage(null);
                    setLocalError(null);
                    setMode('reset-password');
                    return;
                  }
                } catch {
                  // Fallback to navigation
                }
                window.location.href = demoEmailPreview.action_url;
              }}
            >
              Open Password Reset Link
            </button>
          </div>
        )}

        {/* Error Notification Alert */}
        {displayedError && (
          <div
            role="alert"
            style={{
              padding: '0.75rem 1rem',
              backgroundColor: 'var(--color-danger-bg)',
              border: '1px solid var(--color-danger-border)',
              borderRadius: 'var(--radius-md)',
              color: 'var(--color-danger-text)',
              fontSize: '0.825rem',
              display: 'flex',
              alignItems: 'center',
              gap: '0.5rem',
              marginBottom: '1.25rem',
            }}
          >
            <AlertCircle size={16} style={{ flexShrink: 0 }} />
            <span>{displayedError}</span>
          </div>
        )}

        {/* Login Form */}
        {mode === 'login' && (
          <form onSubmit={handleLoginSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '1.15rem' }}>
            <div>
              <label
                htmlFor="login-username"
                style={{
                  display: 'block',
                  fontSize: '0.8rem',
                  fontWeight: 600,
                  color: 'var(--text-main)',
                  marginBottom: '0.35rem',
                }}
              >
                Operator Identity (Username or Email)
              </label>
              <div className="input-with-icon">
                <span className="input-icon">
                  <User size={16} />
                </span>
                <input
                  id="login-username"
                  type="text"
                  className="input"
                  placeholder="Enter your username or email"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  autoComplete="username"
                  disabled={isSubmitting}
                  required
                />
              </div>
            </div>

            <div>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: '0.35rem',
                }}
              >
                <label
                  htmlFor="login-password"
                  style={{
                    fontSize: '0.8rem',
                    fontWeight: 600,
                    color: 'var(--text-main)',
                  }}
                >
                  Password
                </label>
                <button
                  type="button"
                  onClick={() => switchMode('forgot-password')}
                  style={{
                    background: 'none',
                    border: 'none',
                    padding: 0,
                    fontSize: '0.75rem',
                    fontWeight: 600,
                    color: 'var(--color-primary)',
                    cursor: 'pointer',
                  }}
                >
                  Forgot password?
                </button>
              </div>
              <div className="input-with-icon" style={{ position: 'relative' }}>
                <span className="input-icon">
                  <Lock size={16} />
                </span>
                <input
                  id="login-password"
                  type={showPassword ? 'text' : 'password'}
                  className="input"
                  placeholder="••••••••••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="current-password"
                  disabled={isSubmitting}
                  style={{ paddingRight: '2.5rem' }}
                  required
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  style={{
                    position: 'absolute',
                    right: '0.75rem',
                    top: '50%',
                    transform: 'translateY(-50%)',
                    background: 'none',
                    border: 'none',
                    cursor: 'pointer',
                    color: 'var(--text-secondary)',
                    display: 'flex',
                    alignItems: 'center',
                    padding: 0,
                  }}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              className="btn btn-primary"
              disabled={isSubmitting}
              style={{
                width: '100%',
                padding: '0.7rem',
                fontSize: '0.9rem',
                fontWeight: 600,
                justifyContent: 'center',
                marginTop: '0.5rem',
              }}
            >
              {isSubmitting ? (
                <>
                  <Loader2 size={16} className="spin" />
                  <span>Authenticating Session...</span>
                </>
              ) : (
                <>
                  <KeyRound size={16} />
                  <span>Sign In to SOC Console</span>
                </>
              )}
            </button>
          </form>
        )}

        {/* Forgot Password Form */}
        {mode === 'forgot-password' && (
          <form onSubmit={handleForgotPasswordSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div>
              <label
                htmlFor="forgot-email"
                style={{
                  display: 'block',
                  fontSize: '0.8rem',
                  fontWeight: 600,
                  color: 'var(--text-main)',
                  marginBottom: '0.35rem',
                }}
              >
                Registered Email Address
              </label>
              <div className="input-with-icon">
                <span className="input-icon">
                  <Mail size={16} />
                </span>
                <input
                  id="forgot-email"
                  type="email"
                  className="input"
                  placeholder="Enter your account email"
                  value={resetEmail}
                  onChange={(e) => setResetEmail(e.target.value)}
                  autoComplete="email"
                  disabled={isSubmitting}
                  required
                />
              </div>
            </div>

            <button
              type="submit"
              className="btn btn-primary"
              disabled={isSubmitting}
              style={{ width: '100%', padding: '0.7rem', justifyContent: 'center' }}
            >
              {isSubmitting ? (
                <>
                  <Loader2 size={16} className="spin" />
                  <span>Sending Reset Link...</span>
                </>
              ) : (
                <>
                  <Mail size={16} />
                  <span>Send Password Reset Link</span>
                </>
              )}
            </button>

            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => switchMode('login')}
              disabled={isSubmitting}
              style={{ width: '100%', justifyContent: 'center' }}
            >
              <ArrowLeft size={15} />
              <span>Back to Sign In</span>
            </button>
          </form>
        )}

        {/* Accept Invitation / Password Reset Form */}
        {(mode === 'reset-password' || mode === 'accept-invite') && (
          <form onSubmit={handleSetPasswordSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            {mode === 'accept-invite' && (
              <div>
                <label
                  htmlFor="invite-fullname"
                  style={{
                    display: 'block',
                    fontSize: '0.8rem',
                    fontWeight: 600,
                    color: 'var(--text-main)',
                    marginBottom: '0.35rem',
                  }}
                >
                  Display Name (Optional)
                </label>
                <input
                  id="invite-fullname"
                  type="text"
                  className="input"
                  placeholder="Confirm your display name"
                  value={inviteFullName}
                  onChange={(e) => setInviteFullName(e.target.value)}
                  disabled={isSubmitting}
                />
              </div>
            )}

            <div>
              <label
                htmlFor="set-new-password"
                style={{
                  display: 'block',
                  fontSize: '0.8rem',
                  fontWeight: 600,
                  color: 'var(--text-main)',
                  marginBottom: '0.35rem',
                }}
              >
                New Password (min 8 characters)
              </label>
              <input
                id="set-new-password"
                type="password"
                className="input"
                placeholder="Enter a strong password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                autoComplete="new-password"
                minLength={8}
                disabled={isSubmitting}
                required
              />
            </div>

            <div>
              <label
                htmlFor="confirm-new-password"
                style={{
                  display: 'block',
                  fontSize: '0.8rem',
                  fontWeight: 600,
                  color: 'var(--text-main)',
                  marginBottom: '0.35rem',
                }}
              >
                Confirm Password
              </label>
              <input
                id="confirm-new-password"
                type="password"
                className="input"
                placeholder="Re-enter your password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                autoComplete="new-password"
                minLength={8}
                disabled={isSubmitting}
                required
              />
            </div>

            <button
              type="submit"
              className="btn btn-primary"
              disabled={isSubmitting || Boolean(statusMessage)}
              style={{ width: '100%', padding: '0.7rem', justifyContent: 'center' }}
            >
              {isSubmitting ? (
                <>
                  <Loader2 size={16} className="spin" />
                  <span>Saving Password...</span>
                </>
              ) : (
                <>
                  <KeyRound size={16} />
                  <span>{mode === 'accept-invite' ? 'Activate Account' : 'Update Password'}</span>
                </>
              )}
            </button>

            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => switchMode('login')}
              disabled={isSubmitting}
              style={{ width: '100%', justifyContent: 'center' }}
            >
              <ArrowLeft size={15} />
              <span>Back to Sign In</span>
            </button>
          </form>
        )}

        {/* Security & Audit Notice */}
        <div
          style={{
            marginTop: '1.25rem',
            textAlign: 'center',
            fontSize: '0.725rem',
            color: 'var(--text-muted)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            gap: '0.35rem',
          }}
        >
          <CheckCircle2 size={13} color="var(--color-success)" />
          <span>Bcrypt salted hashing · SHA-256 audit logging enforced</span>
        </div>
      </div>
    </div>
  );
};
