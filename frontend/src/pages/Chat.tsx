import { useState, useEffect, useRef } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  MessageSquare, Plus, Trash2, Send, Edit2, CheckSquare,
  Bot, User, ChevronDown, ChevronUp, Sparkles, Shield, Globe, HelpCircle
} from 'lucide-react'
import {
  listChatSessions, createChatSession, getChatMessages,
  deleteChatSession, deleteChatMessage, renameChatSession,
  getChatStatus, streamChatMessage, ChatSession, ChatMessage
} from '../api/client'
import MarkdownRenderer from '../components/MarkdownRenderer'
import ScanIntelligenceCard from '../components/ScanIntelligenceCard'
import { useThemeStore } from '../store/themeStore'

const SUGGESTED_PROMPTS = [
  {
    icon: HelpCircle,
    title: 'How DNS Shield Works',
    prompt: 'Explain everything about DNS Shield: its features, pages, ML XGBoost + SHAP pipeline, and CY-04 detection criteria.',
  },
  {
    icon: Globe,
    title: 'Scan a Suspicious URL',
    prompt: 'Scan https://aGVsbG93b3JsZHRlc3RkYXRh.evil-tunnel.net/exfil?token=123 and tell me all the details.',
  },
  {
    icon: Shield,
    title: 'Scan a Live Website',
    prompt: 'Scan https://github.com and show DNS records, WHOIS info, HTTP headers, and risk assessment.',
  },
  {
    icon: Sparkles,
    title: 'Research DNS Tunneling',
    prompt: 'Research how DNS tunneling tools like iodine and dnscat2 operate and how security teams detect and block them.',
  },
]

// ── Message Bubble ─────────────────────────────────────────────────────────────

function MessageBubble({ msg, onDelete }: { msg: ChatMessage; onDelete: (id: number) => void }) {
  const isUser = msg.role === 'user'
  const [showRaw, setShowRaw] = useState(false)

  let metadata: any = null
  if (!isUser && msg.metadata_json) {
    try { metadata = JSON.parse(msg.metadata_json) } catch {}
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', alignItems: isUser ? 'flex-end' : 'flex-start', width: '100%' }}>
      <div style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        gap: '0.5rem',
        fontSize: '0.7rem',
        color: 'var(--color-text-muted)',
        width: '100%',
        maxWidth: isUser ? '75%' : '88%',
        marginLeft: isUser ? 'auto' : undefined,
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.375rem' }}>
          {isUser ? <User size={12} /> : <Bot size={12} color="var(--color-primary)" />}
          {isUser ? 'You' : 'DNS Shield AI'}
          <span style={{ opacity: 0.5 }}>{new Date(msg.created_at).toLocaleTimeString()}</span>
        </div>
        <button
          onClick={() => {
            if (window.confirm('Delete this message?')) {
              onDelete(msg.id)
            }
          }}
          title="Delete message"
          style={{
            background: 'none',
            border: 'none',
            color: 'var(--color-text-muted)',
            cursor: 'pointer',
            padding: '2px 6px',
            borderRadius: '4px',
            opacity: 0.7,
            display: 'inline-flex',
            alignItems: 'center',
            gap: '0.25rem',
            fontSize: '0.7rem',
          }}
        >
          <Trash2 size={11} /> Delete
        </button>
      </div>

      {isUser ? (
        <div className="bubble-user">
          <div style={{ fontSize: '0.875rem', color: 'var(--color-text)', whiteSpace: 'pre-wrap' }}>{msg.content}</div>
        </div>
      ) : (
        <div className="bubble-assistant" style={{ width: '100%', maxWidth: '88%' }}>
          {metadata && <ScanIntelligenceCard data={metadata} />}
          <div style={{ fontSize: '0.875rem', color: 'var(--color-text)', lineHeight: 1.6 }}>
            <MarkdownRenderer content={msg.content} />
          </div>
          {metadata && (
            <>
              <button
                onClick={() => setShowRaw(r => !r)}
                style={{ marginTop: '0.5rem', fontSize: '0.7rem', color: 'var(--color-text-muted)', background: 'none', border: 'none', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '0.25rem' }}
              >
                {showRaw ? <ChevronUp size={10} /> : <ChevronDown size={10} />}
                {showRaw ? 'Hide scan metadata JSON' : 'View scan metadata JSON'}
              </button>
              {showRaw && (
                <pre style={{ fontSize: '0.7rem', color: 'var(--color-text-muted)', marginTop: '0.5rem', overflow: 'auto', maxHeight: '240px', background: 'var(--color-surface)', padding: '0.6rem', borderRadius: '0.375rem' }}>
                  {JSON.stringify(metadata, null, 2)}
                </pre>
              )}
            </>
          )}
        </div>
      )}
    </div>
  )
}

// ── Typing Indicator ──────────────────────────────────────────────────────────

function TypingIndicator({ streamText, statusText }: { streamText: string; statusText: string }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', alignItems: 'flex-start', width: '100%' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.375rem', fontSize: '0.7rem', color: 'var(--color-text-muted)' }}>
        <Bot size={12} color="var(--color-primary)" /> DNS Shield AI
      </div>
      <div className="bubble-assistant" style={{ maxWidth: '88%', width: '100%' }}>
        {streamText ? (
          <div>
            <MarkdownRenderer content={streamText} />
            <span style={{ display: 'inline-block', width: '2px', height: '14px', background: 'var(--color-primary)', marginLeft: '2px', animation: 'blink 1s step-end infinite', verticalAlign: 'text-bottom' }} />
          </div>
        ) : (
          <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', minHeight: '22px' }}>
            <div style={{ display: 'flex', gap: '0.25rem', alignItems: 'center' }}>
              {[0, 1, 2].map(i => (
                <div key={i} style={{
                  width: '6px', height: '6px', borderRadius: '50%',
                  background: 'var(--color-primary)', opacity: 0.7,
                  animation: `bounce 1s ${i * 0.15}s infinite`,
                }} />
              ))}
            </div>
            {statusText && (
              <span style={{ fontSize: '0.78rem', color: 'var(--color-text-muted)' }}>{statusText}</span>
            )}
          </div>
        )}
      </div>
    </div>
  )
}

// ── Main Chat Page ────────────────────────────────────────────────────────────

export default function Chat() {
  const navigate = useNavigate()
  const [sessions, setSessions] = useState<ChatSession[]>([])
  const [activeSession, setActiveSession] = useState<string | null>(null)
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [input, setInput] = useState('')
  const [sending, setSending] = useState(false)
  const [statusText, setStatusText] = useState('')
  const [streamText, setStreamText] = useState('')
  const [searchQuery, setSearchQuery] = useState('')
  const [editingId, setEditingId] = useState<string | null>(null)
  const [editTitle, setEditTitle] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [chatStatus, setChatStatus] = useState<{ openrouter_configured: boolean; mode: string; model: string } | null>(null)
  const messagesEndRef = useRef<HTMLDivElement>(null)

  const scrollToBottom = () => messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' })

  useEffect(() => {
    loadSessions()
    getChatStatus().then(r => setChatStatus(r.data)).catch(() => {})
  }, [])

  useEffect(() => { scrollToBottom() }, [messages, streamText, statusText])

  const loadSessions = async (query?: string) => {
    const q = query !== undefined ? query : searchQuery
    const r = await listChatSessions(q || undefined)
    setSessions(r.data)
  }

  const loadMessages = async (id: string) => {
    const r = await getChatMessages(id)
    setMessages(r.data)
  }

  const selectSession = (id: string) => {
    setActiveSession(id)
    loadMessages(id)
    setError(null)
  }

  const newSession = async () => {
    const r = await createChatSession()
    setSessions(s => [r.data, ...s])
    setActiveSession(r.data.id)
    setMessages([])
    setError(null)
    return r.data.id
  }

  const deleteSession = async (id: string) => {
    await deleteChatSession(id)
    setSessions(s => s.filter(x => x.id !== id))
    if (activeSession === id) { setActiveSession(null); setMessages([]) }
  }

  const deleteMessage = async (msgId: number) => {
    try {
      await deleteChatMessage(msgId)
      setMessages(m => m.filter(x => x.id !== msgId))
    } catch (e) {
      console.error('Failed to delete message:', e)
    }
  }

  const startRename = (session: ChatSession) => {
    setEditingId(session.id)
    setEditTitle(session.title || '')
  }

  const saveRename = async () => {
    if (!editingId) return
    await renameChatSession(editingId, editTitle)
    setSessions(s => s.map(x => x.id === editingId ? { ...x, title: editTitle } : x))
    setEditingId(null)
  }

  const sendMessage = async (overrideContent?: string) => {
    const content = (overrideContent ?? input).trim()
    if (!content || sending) return
    if (!overrideContent) setInput('')

    setSending(true)
    setError(null)
    setStreamText('')
    setStatusText('Preparing research & scan...')

    try {
      let sid = activeSession
      if (!sid) {
        sid = await newSession()
      }

      const tempUserMsg: ChatMessage = {
        id: Date.now(), session_id: sid, role: 'user',
        content, metadata_json: null, created_at: new Date().toISOString()
      }
      setMessages(m => [...m, tempUserMsg])

      await streamChatMessage(sid, content, '/chat', {
        onStatus: s => setStatusText(s),
        onChunk: acc => {
          setStatusText('')
          setStreamText(acc)
        },
        onDone: async (_meta, clientAction) => {
          setStreamText('')
          setStatusText('')
          await loadMessages(sid!)
          await loadSessions()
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
      setStreamText('')
      setStatusText('')
    }
  }

  return (
    <div style={{ display: 'flex', height: '100vh', overflow: 'hidden' }}>
      {/* Sessions Sidebar */}
      <div style={{
        width: '280px', borderRight: '1px solid var(--color-border)',
        background: 'var(--color-surface)', display: 'flex', flexDirection: 'column', height: '100vh', overflow: 'hidden'
      }}>
        <div style={{ padding: '1rem', borderBottom: '1px solid var(--color-border)' }}>
          <button className="btn-primary" style={{ width: '100%', justifyContent: 'center' }} onClick={newSession}>
            <Plus size={14} /> New Chat
          </button>
          <input
            className="input" style={{ marginTop: '0.75rem' }}
            placeholder="Search conversations..." value={searchQuery}
            onChange={e => {
              const val = e.target.value
              setSearchQuery(val)
              loadSessions(val)
            }}
          />
        </div>

        <div style={{ flex: 1, overflowY: 'auto', padding: '0.5rem' }}>
          {sessions.length === 0 && (
            <div style={{ color: 'var(--color-text-muted)', fontSize: '0.8rem', textAlign: 'center', padding: '2rem 1rem' }}>
              No conversations yet. Start one!
            </div>
          )}
          {sessions.map(s => (
            <div key={s.id} onClick={() => selectSession(s.id)} className="session-item" style={{
              padding: '0.75rem', borderRadius: '0.5rem', cursor: 'pointer',
              background: activeSession === s.id ? 'var(--color-primary)1a' : 'transparent',
              border: activeSession === s.id ? '1px solid var(--color-primary)33' : '1px solid transparent',
              marginBottom: '0.25rem', transition: 'all 0.15s',
            }}>
              {editingId === s.id ? (
                <div style={{ display: 'flex', gap: '0.5rem' }} onClick={e => e.stopPropagation()}>
                  <input className="input" value={editTitle} onChange={e => setEditTitle(e.target.value)}
                    onKeyDown={e => e.key === 'Enter' && saveRename()} style={{ padding: '0.25rem 0.5rem', fontSize: '0.8rem' }} autoFocus />
                  <button onClick={saveRename} style={{ color: 'var(--color-primary)', background: 'none', border: 'none', cursor: 'pointer' }}>
                    <CheckSquare size={14} />
                  </button>
                </div>
              ) : (
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <MessageSquare size={13} color={activeSession === s.id ? 'var(--color-primary)' : 'var(--color-text-muted)'} />
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ fontSize: '0.8rem', fontWeight: 500, color: 'var(--color-text)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {s.title || 'Untitled'}
                    </div>
                    <div style={{ fontSize: '0.7rem', color: 'var(--color-text-muted)' }}>
                      {new Date(s.updated_at).toLocaleDateString()}
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: '0.25rem', alignItems: 'center' }}>
                    <button
                      onClick={e => { e.stopPropagation(); startRename(s) }}
                      title="Rename conversation"
                      style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--color-text-muted)', padding: '0.3rem', borderRadius: '0.25rem' }}
                    >
                      <Edit2 size={12} />
                    </button>
                    <button
                      onClick={e => {
                        e.stopPropagation()
                        if (window.confirm(`Delete conversation "${s.title || 'Untitled'}"?`)) {
                          deleteSession(s.id)
                        }
                      }}
                      title="Delete conversation"
                      style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--color-danger)', padding: '0.3rem', borderRadius: '0.25rem' }}
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
      </div>

      {/* Main Chat Area */}
      <div style={{ flex: 1, display: 'flex', flexDirection: 'column', height: '100vh', overflow: 'hidden' }}>
        {/* Header */}
        <div style={{ padding: '1rem 1.5rem', borderBottom: '1px solid var(--color-border)', background: 'var(--color-surface)', flexShrink: 0, display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '1rem' }}>
          <div>
            <h1 style={{ fontSize: '1rem', fontWeight: 700, color: 'var(--color-text)', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <Bot size={18} color="var(--color-primary)" /> DNS Shield AI Research & URL Scanner
              {chatStatus && (
                <span style={{
                  fontSize: '0.68rem',
                  fontWeight: 600,
                  padding: '0.15rem 0.55rem',
                  borderRadius: '9999px',
                  background: 'var(--color-primary)1a',
                  color: 'var(--color-primary)',
                  border: '1px solid var(--color-primary)44',
                }}>
                  {chatStatus.openrouter_configured ? `OpenRouter · ${chatStatus.model}` : 'Smart Assistant & URL Scanner'}
                </span>
              )}
            </h1>
            <p style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)', marginTop: '0.125rem' }}>
              Ask anything about this website, research cybersecurity questions, or paste any URL/domain for live ML + DNS + WHOIS + HTTP inspection
            </p>
          </div>
          {activeSession && (
            <button
              onClick={() => {
                if (window.confirm('Delete this entire conversation?')) {
                  deleteSession(activeSession)
                }
              }}
              className="btn-secondary"
              style={{
                color: 'var(--color-danger)',
                borderColor: 'var(--color-danger)44',
                fontSize: '0.75rem',
                padding: '0.4rem 0.8rem',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.35rem',
                cursor: 'pointer',
              }}
            >
              <Trash2 size={13} /> Delete Chat
            </button>
          )}
        </div>

        {/* Messages */}
        <div style={{ flex: 1, overflowY: 'auto', padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
          {(!activeSession || (messages.length === 0 && !sending)) && (
            <div style={{ maxWidth: '720px', margin: '1.5rem auto', width: '100%' }}>
              <div style={{ textAlign: 'center', marginBottom: '1.75rem' }}>
                <Bot size={44} color="var(--color-primary)" style={{ margin: '0 auto 0.75rem', opacity: 0.85 }} />
                <div style={{ fontSize: '1.25rem', fontWeight: 700, color: 'var(--color-text)', marginBottom: '0.4rem' }}>
                  DNS Shield Intelligence Assistant
                </div>
                <div style={{ fontSize: '0.86rem', color: 'var(--color-text-muted)', maxWidth: '520px', margin: '0 auto', lineHeight: 1.6 }}>
                  Ask unlimited questions about how this platform works, research cybersecurity threats, or paste any URL to run a live ML + DNS + WHOIS + HTTP security scan.
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '0.75rem' }}>
                {SUGGESTED_PROMPTS.map(({ icon: Icon, title, prompt }) => (
                  <button
                    key={title}
                    className="card"
                    onClick={() => sendMessage(prompt)}
                    style={{ textAlign: 'left', cursor: 'pointer', padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.35rem' }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontWeight: 600, fontSize: '0.85rem', color: 'var(--color-primary)' }}>
                      <Icon size={15} /> {title}
                    </div>
                    <div style={{ fontSize: '0.76rem', color: 'var(--color-text-muted)', lineHeight: 1.45 }}>
                      {prompt}
                    </div>
                  </button>
                ))}
              </div>
            </div>
          )}

          {messages.map(m => <MessageBubble key={m.id} msg={m} onDelete={deleteMessage} />)}
          {sending && <TypingIndicator streamText={streamText} statusText={statusText} />}
          {error && (
            <div style={{ color: 'var(--color-danger)', fontSize: '0.875rem', padding: '0.75rem', background: 'var(--color-danger)11', borderRadius: '0.5rem', border: '1px solid var(--color-danger)33' }}>
              ⚠ {error}
            </div>
          )}
          <div ref={messagesEndRef} />
        </div>

        {/* Input (always available — auto-creates session on first send) */}
        <div style={{ padding: '1rem 1.5rem', borderTop: '1px solid var(--color-border)', background: 'var(--color-surface)', flexShrink: 0 }}>
          <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'flex-end' }}>
            <textarea
              className="input"
              rows={2}
              style={{ resize: 'none', flex: 1, fontFamily: 'inherit' }}
              placeholder="Paste any URL/domain to scan, ask how DNS Shield works, or ask any research question..."
              value={input}
              onChange={e => setInput(e.target.value)}
              onKeyDown={e => {
                if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendMessage() }
              }}
              disabled={sending}
            />
            <button className="btn-primary" onClick={() => sendMessage()} disabled={!input.trim() || sending}
              style={{ padding: '0.75rem', aspectRatio: '1', justifyContent: 'center' }}>
              <Send size={16} />
            </button>
          </div>
          <div style={{ fontSize: '0.7rem', color: 'var(--color-text-muted)', marginTop: '0.5rem' }}>
            Enter ↵ to send · Shift+Enter for new line · URLs & domains trigger full ML + SHAP + DNS + WHOIS + HTTP + Web Research scanning
          </div>
        </div>
      </div>

      <style>{`
        @keyframes bounce { 0%,100% { transform: translateY(0); } 50% { transform: translateY(-4px); } }
        @keyframes blink { 0%,100% { opacity: 1; } 50% { opacity: 0; } }
      `}</style>
    </div>
  )
}
