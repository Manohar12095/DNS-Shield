import React from 'react'

interface MarkdownRendererProps {
  content: string
}

export default function MarkdownRenderer({ content }: MarkdownRendererProps) {
  const lines = content.split('\n')
  const elements: React.ReactNode[] = []
  let inCodeBlock = false
  let codeBlockContent: string[] = []
  let codeBlockLang = ''

  const renderInline = (text: string): React.ReactNode => {
    const parts: React.ReactNode[] = []
    let key = 0
    const regex = /(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*|\[[^\]]+\]\([^)]+\))/g
    let match: RegExpExecArray | null
    let lastIndex = 0

    while ((match = regex.exec(text)) !== null) {
      if (match.index > lastIndex) {
        parts.push(text.substring(lastIndex, match.index))
      }
      const token = match[0]
      if (token.startsWith('`') && token.endsWith('`')) {
        parts.push(
          <code
            key={key++}
            style={{
              background: 'var(--color-surface)',
              padding: '0.12rem 0.35rem',
              borderRadius: '0.25rem',
              fontSize: '0.84em',
              fontFamily: 'JetBrains Mono, monospace',
              color: 'var(--color-primary)',
              border: '1px solid var(--color-border)',
              wordBreak: 'break-word',
            }}
          >
            {token.slice(1, -1)}
          </code>
        )
      } else if (token.startsWith('**') && token.endsWith('**')) {
        parts.push(<strong key={key++} style={{ fontWeight: 600, color: 'var(--color-text)' }}>{token.slice(2, -2)}</strong>)
      } else if (token.startsWith('*') && token.endsWith('*')) {
        parts.push(<em key={key++}>{token.slice(1, -1)}</em>)
      } else if (token.startsWith('[') && token.includes('](')) {
        const idx = token.indexOf('](')
        const linkText = token.slice(1, idx)
        const linkUrl = token.slice(idx + 2, -1)
        const safeHref = /^https?:\/\//i.test(linkUrl) || linkUrl.startsWith('/') ? linkUrl : '#'
        parts.push(
          <a
            key={key++}
            href={safeHref}
            target={safeHref.startsWith('/') ? undefined : '_blank'}
            rel={safeHref.startsWith('/') ? undefined : 'noopener noreferrer'}
            style={{ color: 'var(--color-primary)', textDecoration: 'underline', wordBreak: 'break-word' }}
          >
            {linkText}
          </a>
        )
      }
      lastIndex = regex.lastIndex
    }

    if (lastIndex < text.length) {
      parts.push(text.substring(lastIndex))
    }

    return parts.length > 0 ? parts : text
  }

  const parseTableRow = (row: string) =>
    row
      .trim()
      .replace(/^\|/, '')
      .replace(/\|$/, '')
      .split('|')
      .map(cell => cell.trim())

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]

    if (line.startsWith('```')) {
      if (!inCodeBlock) {
        inCodeBlock = true
        codeBlockLang = line.slice(3).trim()
        codeBlockContent = []
      } else {
        inCodeBlock = false
        elements.push(
          <div
            key={`code-${i}`}
            style={{
              background: 'var(--color-surface)',
              border: '1px solid var(--color-border)',
              borderRadius: '0.5rem',
              padding: '0.75rem 1rem',
              margin: '0.5rem 0',
              overflowX: 'auto',
            }}
          >
            {codeBlockLang && (
              <div style={{ fontSize: '0.7rem', color: 'var(--color-text-muted)', marginBottom: '0.25rem', textTransform: 'uppercase' }}>
                {codeBlockLang}
              </div>
            )}
            <pre style={{ margin: 0, fontSize: '0.8rem', fontFamily: 'JetBrains Mono, monospace', color: 'var(--color-text)' }}>
              {codeBlockContent.join('\n')}
            </pre>
          </div>
        )
      }
      continue
    }

    if (inCodeBlock) {
      codeBlockContent.push(line)
      continue
    }

    // Markdown table block
    if (line.trim().startsWith('|') && i + 1 < lines.length && /^\|?[\s:-]+\|/.test(lines[i + 1].trim())) {
      const headers = parseTableRow(line)
      i += 2 // skip separator line
      const rows: string[][] = []
      while (i < lines.length && lines[i].trim().startsWith('|')) {
        rows.push(parseTableRow(lines[i]))
        i++
      }
      i-- // outer loop will increment

      elements.push(
        <div key={`table-${i}`} style={{ overflowX: 'auto', margin: '0.5rem 0', borderRadius: '0.5rem', border: '1px solid var(--color-border)' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.8rem' }}>
            <thead>
              <tr style={{ background: 'var(--color-surface)' }}>
                {headers.map((h, idx) => (
                  <th key={idx} style={{ padding: '0.5rem 0.75rem', textAlign: 'left', color: 'var(--color-text-muted)', fontWeight: 600, borderBottom: '1px solid var(--color-border)' }}>
                    {renderInline(h)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r, rIdx) => (
                <tr key={rIdx} style={{ borderBottom: rIdx < rows.length - 1 ? '1px solid var(--color-border)' : 'none' }}>
                  {r.map((cell, cIdx) => (
                    <td key={cIdx} style={{ padding: '0.45rem 0.75rem', color: 'var(--color-text)', verticalAlign: 'top' }}>
                      {renderInline(cell)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )
      continue
    }

    if (line.trim() === '---' || line.trim() === '***') {
      elements.push(<hr key={i} style={{ border: 'none', borderTop: '1px solid var(--color-border)', margin: '0.75rem 0' }} />)
    } else if (line.startsWith('> ')) {
      elements.push(
        <blockquote
          key={i}
          style={{
            borderLeft: '3px solid var(--color-primary)',
            padding: '0.35rem 0.75rem',
            margin: '0.4rem 0',
            background: 'var(--color-surface)',
            borderRadius: '0 0.375rem 0.375rem 0',
            fontSize: '0.85rem',
            color: 'var(--color-text)',
          }}
        >
          {renderInline(line.slice(2))}
        </blockquote>
      )
    } else if (line.startsWith('### ')) {
      elements.push(
        <h3 key={i} style={{ fontSize: '0.95rem', fontWeight: 600, color: 'var(--color-text)', margin: '0.75rem 0 0.25rem' }}>
          {renderInline(line.slice(4))}
        </h3>
      )
    } else if (line.startsWith('## ')) {
      elements.push(
        <h2 key={i} style={{ fontSize: '1.05rem', fontWeight: 700, color: 'var(--color-text)', margin: '0.9rem 0 0.35rem' }}>
          {renderInline(line.slice(3))}
        </h2>
      )
    } else if (line.startsWith('# ')) {
      elements.push(
        <h1 key={i} style={{ fontSize: '1.2rem', fontWeight: 700, color: 'var(--color-text)', margin: '1rem 0 0.4rem' }}>
          {renderInline(line.slice(2))}
        </h1>
      )
    } else if (/^\s*[-*]\s+/.test(line)) {
      const indent = line.search(/\S/)
      const text = line.replace(/^\s*[-*]\s+/, '')
      elements.push(
        <div key={i} style={{ display: 'flex', gap: '0.5rem', margin: `0.2rem 0 0.2rem ${Math.min(indent, 6) * 0.35 + 0.35}rem` }}>
          <span style={{ color: 'var(--color-primary)', flexShrink: 0 }}>•</span>
          <span style={{ fontSize: '0.86rem', color: 'var(--color-text)', lineHeight: 1.55 }}>{renderInline(text)}</span>
        </div>
      )
    } else if (/^\s*\d+\.\s/.test(line)) {
      const match = line.match(/^\s*(\d+)\.\s(.*)$/)
      if (match) {
        elements.push(
          <div key={i} style={{ display: 'flex', gap: '0.5rem', margin: '0.2rem 0 0.2rem 0.4rem' }}>
            <span style={{ color: 'var(--color-primary)', fontWeight: 600, minWidth: '1.2rem' }}>{match[1]}.</span>
            <span style={{ fontSize: '0.86rem', color: 'var(--color-text)', lineHeight: 1.55 }}>{renderInline(match[2])}</span>
          </div>
        )
      }
    } else if (line.trim() === '') {
      elements.push(<div key={i} style={{ height: '0.4rem' }} />)
    } else {
      elements.push(
        <p key={i} style={{ fontSize: '0.86rem', color: 'var(--color-text)', lineHeight: 1.6, margin: '0.2rem 0' }}>
          {renderInline(line)}
        </p>
      )
    }
  }

  return <div style={{ display: 'flex', flexDirection: 'column' }}>{elements}</div>
}
