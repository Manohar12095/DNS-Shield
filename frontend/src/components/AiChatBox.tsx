import { useState, useEffect, useRef } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import {
  Bot, X, Send, Plus, Maximize2, Minimize2, ExternalLink,
  Sparkles, Shield, Globe, HelpCircle, User
} from 'lucide-react'
import {
  createChatSession,
  getChatMessages,
  getChatStatus,
  streamChatMessage,
  ChatMessage,
} from '../api/client'
import MarkdownRenderer from './MarkdownRenderer'
import ScanIntelligenceCard from './ScanIntelligenceCard'
import { useThemeStore } from '../store/themeStore'

const STORAGE_KEY = 'dns_shield_widget_session_id'

const PAGE_LABELS: Record<string, string> = {
  '/': 'Dashboard',
  '/analyze': 'Analyze',
  '/history': 'History',
  '/settings': 'Settings',
}

export default function AiChatBox() {
  const location = useLocation()
  const navigate = useNavigate()

  const [open, setOpen] = useState(false)
  const [expanded, setExpanded] = useState(false)
  const [sessionId, setSessionId] = useState<string | null>(() => localStorage.getItem(STORAGE_KEY))
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [input, setInput] = useState('')
  const [sending, setSending] = useState(false)
  const [statusText, setStatusText] = useState('')
  const [streamText, setStreamText] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [engineMode, setEngineMode] = useState<string>('builtin_research')

  const endRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (open) {
      getChatStatus()
        .then(r => setEngineMode(r.data.mode))
        .catch(() => {})
    }
  }, [open])

  useEffect(() => {
    if (open && sessionId) {
      getChatMessages(sessionId)
        .then(r => setMessages(r.data))
        .catch(() => {
          localStorage.removeItem(STORAGE_KEY)
          setSessionId(null)
          setMessages([])
        })
    }
  }, [open, sessionId])

  useEffect(() => {
    if (open) {
      endRef.current?.scrollIntoView({ behavior: 'smooth' })
    }
  }, [messages, streamText, statusText, open])

  // Do not show floating widget on the dedicated /chat page
  if (location.pathname === '/chat') return null

  const ensureSession = async (): Promise<string> => {
    if (sessionId) return sessionId
    const res = await createChatSession('Quick AI Assistant')
    const newId = res.data.id
    localStorage.setItem(STORAGE_KEY, newId)
    setSessionId(newId)
    return newId
  }

  const startFreshChat = async () => {
    setError(null)
    setStreamText('')
    setStatusText('')
    try {
      const res = await createChatSession('Quick AI Assistant')
      localStorage.setItem(STORAGE_KEY, res.data.id)
      setSessionId(res.data.id)
      setMessages([])
    } catch {
      setError('Could not connect to backend.')
    }
  }

  const handleSend = async (overrideText?: string) => {
    const text = (overrideText ?? input).trim()
    if (!text || sending) return
    if (!overrideText) setInput('')
    setSending(true)
    setError(null)
    setStreamText('')
    setStatusText('Thinking...')

    try {
      const sid = await ensureSession()
      const tempUserMsg: ChatMessage = {
        id: Date.now(),
        session_id: sid,
        role: 'user',
        content: text,
        metadata_json: null,
        created_at: new Date().toISOString(),
      }
      setMessages(prev => [...prev, tempUserMsg])

      await streamChatMessage(sid, text, location.pathname, {
        onStatus: s => setStatusText(s),
        onChunk: acc => {
          setStatusText('')
          setStreamText(acc)
        },
        onDone: async (_meta, clientAction) => {
          setStreamText('')
          setStatusText('')
          const updated = await getChatMessages(sid)
          setMessages(updated.data)
          if (clientAction?.type === 'refresh_theme') {
            await useThemeStore.getState().loadFromServer()
          } else if (clientAction?.type === 'navigate' && clientAction.path) {
            navigate(clientAction.path)
          }
        },
      })
    } catch (e: any) {
      setError(e?.message || 'Connection error. Is the backend running?')
    } finally {
      setSending(false)
      setStatusText('')
      setStreamText('')
    }
  }

  const pageName = PAGE_LABELS[location.pathname] || 'this page'
  const quickPrompts = [
    { icon: HelpCircle, label: 'How this site works', prompt: 'Explain how DNS Shield works and all its features.' },
    { icon: Shield, label: 'Show recent threats', prompt: 'Show my recent scans and flagged threats.' },
    { icon: Globe, label: 'Run a test URL scan', prompt: 'Run a test scan' },
    { icon: Sparkles, label: `Switch theme / ${pageName}`, prompt: 'Switch theme to Midnight Blue' },
  ]

  return (
    <div style={{ position: 'fixed', bottom: '1.25rem', right: '1.25rem', zIndex: 1000 }}>
      {/* Floating Launcher Button */}
      {!open && (
        <button
          onClick={() => setOpen(true)}
          className="glow-primary"
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '0.6rem',
            padding: '0.75rem 1.15rem',
            borderRadius: '9999px',
            border: '1px solid var(--color-primary)',
            background: 'linear-gradient(135deg, var(--color-primary), var(--color-accent))',
            color: '#000',
            fontWeight: 700,
            fontSize: '0.85rem',
            cursor: 'pointer',
            transition: 'transform 0.15s ease',
          }}
          onMouseEnter={e => { e.currentTarget.style.transform = 'translateY(-2px) scale(1.02)' }}
          onMouseLeave={e => { e.currentTarget.style.transform = 'none' }}
        >
          <Bot size={18} strokeWidth={2.4} />
          <span>AI Chat & URL Scanner</span>
        </button>
      )}

      {/* Floating Chat Box Drawer */}
      {open && (
        <div
          className="animate-slide-up"
          style={{
            width: expanded ? 'min(700px, calc(100vw - 2rem))' : 'min(420px, calc(100vw - 2rem))',
            height: expanded ? 'min(82vh, 760px)' : 'min(590px, calc(100vh - 2.5rem))',
            background: 'var(--color-surface)',
            border: '1px solid var(--color-border)',
            borderRadius: '1rem',
            boxShadow: '0 20px 50px rgba(0,0,0,0.55), 0 0 0 1px var(--color-primary)33',
            display: 'flex',
            flexDirection: 'column',
            overflow: 'hidden',
          }}
        >
          {/* Header */}
          <div style={{
            padding: '0.8rem 1rem',
            borderBottom: '1px solid var(--color-border)',
            background: 'var(--color-surface-2)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '0.5rem',
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', minWidth: 0 }}>
              <div style={{
                width: '30px', height: '30px', borderRadius: '8px',
                background: 'linear-gradient(135deg, var(--color-primary), var(--color-accent))',
                display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0,
              }}>
                <Bot size={16} color="#000" strokeWidth={2.5} />
              </div>
              <div style={{ minWidth: 0 }}>
                <div style={{ fontSize: '0.85rem', fontWeight: 700, color: 'var(--color-text)' }}>
                  DNS Shield AI Box
                </div>
                <div style={{ fontSize: '0.68rem', color: 'var(--color-text-muted)', display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                  <span style={{ width: '6px', height: '6px', borderRadius: '50%', background: 'var(--color-primary)' }} />
                  {engineMode === 'openrouter' ? 'Online · OpenRouter LLM' : 'Online · Smart Assistant & Scanner'}
                </div>
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '0.25rem' }}>
              <button
                onClick={startFreshChat}
                title="New chat"
                style={{ background: 'none', border: 'none', color: 'var(--color-text-muted)', cursor: 'pointer', padding: '0.35rem', borderRadius: '0.35rem' }}
              >
                <Plus size={15} />
              </button>
              <button
                onClick={() => setExpanded(e => !e)}
                title={expanded ? 'Compact view' : 'Expand box'}
                style={{ background: 'none', border: 'none', color: 'var(--color-text-muted)', cursor: 'pointer', padding: '0.35rem', borderRadius: '0.35rem' }}
              >
                {expanded ? <Minimize2 size={14} /> : <Maximize2 size={14} />}
              </button>
              <button
                onClick={() => { setOpen(false); navigate('/chat') }}
                title="Open full AI Chat page"
                style={{ background: 'none', border: 'none', color: 'var(--color-text-muted)', cursor: 'pointer', padding: '0.35rem', borderRadius: '0.35rem' }}
              >
                <ExternalLink size={14} />
              </button>
              <button
                onClick={() => setOpen(false)}
                title="Close chat box"
                style={{ background: 'none', border: 'none', color: 'var(--color-text-muted)', cursor: 'pointer', padding: '0.35rem', borderRadius: '0.35rem' }}
              >
                <X size={16} />
              </button>
            </div>
          </div>

          {/* Messages Area */}
          <div style={{ flex: 1, overflowY: 'auto', padding: '0.9rem', display: 'flex', flexDirection: 'column', gap: '0.9rem' }}>
            {messages.length === 0 && !sending && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem', padding: '0.5rem 0' }}>
                <div style={{
                  padding: '0.85rem',
                  borderRadius: '0.75rem',
                  background: 'var(--color-surface-2)',
                  border: '1px solid var(--color-border)',
                  fontSize: '0.8rem',
                  color: 'var(--color-text)',
                  lineHeight: 1.55,
                }}>
                  <div style={{ fontWeight: 700, marginBottom: '0.25rem', color: 'var(--color-primary)' }}>
                    Ask anything or paste any URL!
                  </div>
                  I can explain how <strong>DNS Shield</strong> works, scan any pasted <strong>URL or domain</strong> (ML + SHAP + DNS + WHOIS + HTTP), and research any cybersecurity or technical topic.
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.45rem' }}>
                  {quickPrompts.map(({ icon: Icon, label, prompt }) => (
                    <button
                      key={label}
                      onClick={() => handleSend(prompt)}
                      style={{
                        textAlign: 'left',
                        padding: '0.55rem 0.65rem',
                        borderRadius: '0.5rem',
                        background: 'var(--color-surface-2)',
                        border: '1px solid var(--color-border)',
                        color: 'var(--color-text)',
                        fontSize: '0.74rem',
                        cursor: 'pointer',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '0.4rem',
                        transition: 'border-color 0.15s',
                      }}
                      onMouseEnter={e => { e.currentTarget.style.borderColor = 'var(--color-primary)' }}
                      onMouseLeave={e => { e.currentTarget.style.borderColor = 'var(--color-border)' }}
                    >
                      <Icon size={13} color="var(--color-primary)" style={{ flexShrink: 0 }} />
                      <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{label}</span>
                    </button>
                  ))}
                </div>
              </div>
            )}

            {messages.map(msg => {
              const isUser = msg.role === 'user'
              let meta: any = null
              if (!isUser && msg.metadata_json) {
                try { meta = JSON.parse(msg.metadata_json) } catch {}
              }
              return (
                <div key={msg.id} style={{ display: 'flex', flexDirection: 'column', alignItems: isUser ? 'flex-end' : 'flex-start', gap: '0.2rem' }}>
                  <div style={{ fontSize: '0.66rem', color: 'var(--color-text-muted)', display: 'flex', alignItems: 'center', gap: '0.3rem' }}>
                    {isUser ? <User size={10} /> : <Bot size={10} color="var(--color-primary)" />}
                    {isUser ? 'You' : 'DNS Shield AI'}
                  </div>
                  {isUser ? (
                    <div className="bubble-user" style={{ maxWidth: '86%', fontSize: '0.82rem', padding: '0.55rem 0.8rem' }}>
                      {msg.content}
                    </div>
                  ) : (
                    <div className="bubble-assistant" style={{ maxWidth: '96%', width: '100%', padding: '0.7rem 0.85rem' }}>
                      {meta && <ScanIntelligenceCard data={meta} compact />}
                      <MarkdownRenderer content={msg.content} />
                    </div>
                  )}
                </div>
              )
            })}

            {sending && (
              <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-start', gap: '0.2rem' }}>
                <div style={{ fontSize: '0.66rem', color: 'var(--color-text-muted)', display: 'flex', alignItems: 'center', gap: '0.3rem' }}>
                  <Bot size={10} color="var(--color-primary)" /> DNS Shield AI
                </div>
                <div className="bubble-assistant" style={{ maxWidth: '96%', width: '100%', padding: '0.7rem 0.85rem' }}>
                  {statusText && !streamText && (
                    <div style={{ fontSize: '0.78rem', color: 'var(--color-primary)', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                      <span style={{ width: '7px', height: '7px', borderRadius: '50%', background: 'var(--color-primary)', animation: 'pulse 1.2s infinite' }} />
                      {statusText}
                    </div>
                  )}
                  {streamText && <MarkdownRenderer content={streamText} />}
                </div>
              </div>
            )}

            {error && (
              <div style={{ fontSize: '0.78rem', color: 'var(--color-danger)', background: 'var(--color-danger)15', border: '1px solid var(--color-danger)33', padding: '0.55rem 0.75rem', borderRadius: '0.5rem' }}>
                {error}
              </div>
            )}
            <div ref={endRef} />
          </div>

          {/* Input Bar */}
          <div style={{ padding: '0.7rem 0.85rem', borderTop: '1px solid var(--color-border)', background: 'var(--color-surface-2)' }}>
            <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'flex-end' }}>
              <textarea
                className="input"
                rows={2}
                style={{ resize: 'none', flex: 1, fontSize: '0.82rem', padding: '0.45rem 0.65rem' }}
                placeholder="Ask anything or paste a URL to scan..."
                value={input}
                onChange={e => setInput(e.target.value)}
                onKeyDown={e => {
                  if (e.key === 'Enter' && !e.shiftKey) {
                    e.preventDefault()
                    handleSend()
                  }
                }}
                disabled={sending}
              />
              <button
                className="btn-primary"
                onClick={() => handleSend()}
                disabled={!input.trim() || sending}
                style={{ padding: '0.65rem', justifyContent: 'center' }}
                title="Send message"
              >
                <Send size={15} />
              </button>
            </div>
            <div style={{ fontSize: '0.65rem', color: 'var(--color-text-muted)', marginTop: '0.35rem', display: 'flex', justifyContent: 'space-between' }}>
              <span>Enter ↵ to send · Paste URLs to scan</span>
              <span style={{ cursor: 'pointer', color: 'var(--color-primary)' }} onClick={() => { setOpen(false); navigate('/chat') }}>
                Full Chat Workspace →
              </span>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

