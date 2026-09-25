import React from 'react';
import { ExternalLink } from 'lucide-react';

export interface StructuredFindingDetails {
  summary: string;
  details: string | null;
  affectedCode: string[];
  pocScript: string | null;
  pocLanguage: string;
  pocObserved: string | null;
  pocEvidence: string | null;
  securityImpact: string[];
  suggestedFixText: string | null;
  suggestedFixCode: string | null;
  suggestedFixLanguage: string;
  hasSections: boolean;
}

export const parseStructuredFinding = (
  desc?: string,
  remediation?: string,
  evidence?: any
): StructuredFindingDetails => {
  if (!desc) {
    return {
      summary: 'Continuous dynamic and static vulnerability analysis detected this security weakness violating compliance policy.',
      details: null,
      affectedCode: [],
      pocScript: null,
      pocLanguage: 'bash',
      pocObserved: null,
      pocEvidence: null,
      securityImpact: [],
      suggestedFixText: remediation || null,
      suggestedFixCode: null,
      suggestedFixLanguage: 'ts',
      hasSections: false,
    };
  }

  const sections: Record<string, string> = {};
  const sectionRegex = /^#{2,3}\s+(.+)$/gm;
  let match: RegExpExecArray | null;
  const indices: { header: string; index: number; length: number }[] = [];

  while ((match = sectionRegex.exec(desc)) !== null) {
    indices.push({ header: match[1].trim(), index: match.index, length: match[0].length });
  }

  if (indices.length === 0) {
    return {
      summary: desc,
      details: null,
      affectedCode: [],
      pocScript: null,
      pocLanguage: 'bash',
      pocObserved: null,
      pocEvidence: null,
      securityImpact: [],
      suggestedFixText: remediation || null,
      suggestedFixCode: null,
      suggestedFixLanguage: 'ts',
      hasSections: false,
    };
  }

  for (let i = 0; i < indices.length; i++) {
    const current = indices[i];
    const startIndex = current.index + current.length;
    const endIndex = i + 1 < indices.length ? indices[i + 1].index : desc.length;
    const content = desc.slice(startIndex, endIndex).trim();
    sections[current.header.toLowerCase()] = content;
  }

  // Extract Summary
  let summary =
    sections['summary'] ||
    sections['overview'] ||
    sections['flaw summary'] ||
    '';
  if (!summary) {
    summary = desc.slice(0, indices[0].index).trim();
  }

  // Extract Details / Root Cause
  const details =
    sections['details'] ||
    sections['detailed mechanism'] ||
    sections['root cause'] ||
    sections['mechanism'] ||
    null;

  // Extract Affected code / Versions
  const affectedRaw =
    sections['affected code'] ||
    sections['versions'] ||
    sections['affected versions'] ||
    '';
  const affectedCode: string[] = [];
  if (affectedRaw) {
    const lines = affectedRaw.split('\n');
    for (const l of lines) {
      const clean = l.replace(/^[-*]\s+/, '').trim();
      if (clean && clean.length < 140 && (clean.includes('/') || clean.includes('.') || clean.includes('`') || clean.includes('<=') || clean.includes('>='))) {
        affectedCode.push(clean);
      }
    }
  }

  // Extract PoC
  const pocRaw =
    sections['reproducible poc'] ||
    sections['poc'] ||
    sections['minimal reproduction'] ||
    sections['reproduction scenario'] ||
    '';
  let pocScript: string | null = null;
  let pocLanguage = 'bash';
  let pocObserved: string | null = null;
  let pocEvidence: string | null = null;

  if (pocRaw) {
    const codeMatch = pocRaw.match(/```([a-zA-Z0-9_-]*)\n([\s\S]*?)```/);
    if (codeMatch) {
      pocLanguage = codeMatch[1] || 'bash';
      pocScript = codeMatch[2].trim();
    }

    const observedMatch = pocRaw.match(/Observed:\s*([\s\S]*?)(?:Example|```|$)/i);
    if (observedMatch) {
      pocObserved = observedMatch[1].trim();
    }

    const allCodeBlocks = [...pocRaw.matchAll(/```([a-zA-Z0-9_-]*)\n([\s\S]*?)```/g)];
    if (allCodeBlocks.length > 1) {
      pocEvidence = allCodeBlocks[1][2].trim();
    }
  }

  // Extract Security Impact
  const impactRaw = sections['security impact'] || sections['impact'] || '';
  const securityImpact: string[] = [];
  if (impactRaw) {
    const lines = impactRaw.split('\n');
    let intro = '';
    for (const l of lines) {
      const clean = l.replace(/^[-*]\s+/, '').trim();
      if (clean) {
        if (l.trim().startsWith('-') || l.trim().startsWith('*')) {
          securityImpact.push(clean);
        } else if (!intro && clean.length > 20) {
          intro = clean;
        }
      }
    }
    if (securityImpact.length === 0 && intro) {
      securityImpact.push(intro);
    }
  }

  // Extract Suggested Fix
  const fixRaw = sections['suggested fix'] || sections['fix'] || sections['remediation'] || '';
  let suggestedFixText: string | null = null;
  let suggestedFixCode: string | null = null;
  let suggestedFixLanguage = 'ts';

  if (fixRaw) {
    const fixCodeMatch = fixRaw.match(/```([a-zA-Z0-9_-]*)\n([\s\S]*?)```/);
    if (fixCodeMatch) {
      suggestedFixLanguage = fixCodeMatch[1] || 'ts';
      suggestedFixCode = fixCodeMatch[2].trim();
      suggestedFixText = fixRaw.replace(fixCodeMatch[0], '').trim();
    } else {
      suggestedFixText = fixRaw;
    }
  } else if (remediation) {
    suggestedFixText = remediation;
  }

  return {
    summary: summary || desc,
    details,
    affectedCode,
    pocScript,
    pocLanguage,
    pocObserved,
    pocEvidence,
    securityImpact,
    suggestedFixText,
    suggestedFixCode,
    suggestedFixLanguage,
    hasSections: true,
  };
};

export const renderFormattedMarkdown = (text: string) => {
  if (!text) return null;
  const paragraphs = text.split(/\n\s*\n/);

  return (
    <div className="space-y-2">
      {paragraphs.map((para, pIdx) => {
        const parts: (string | JSX.Element)[] = [];
        const regex = /(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\([^)]+\))/g;
        let lastIdx = 0;
        let m: RegExpExecArray | null;

        while ((m = regex.exec(para)) !== null) {
          if (m.index > lastIdx) {
            parts.push(para.slice(lastIdx, m.index));
          }
          const token = m[0];
          if (token.startsWith('**') && token.endsWith('**')) {
            parts.push(
              <strong key={`b-${pIdx}-${m.index}`} className="font-semibold text-[#24262B]">
                {token.slice(2, -2)}
              </strong>
            );
          } else if (token.startsWith('`') && token.endsWith('`')) {
            parts.push(
              <code
                key={`c-${pIdx}-${m.index}`}
                className="px-1.5 py-0.5 rounded bg-[#EEF2FF] text-[#4763C4] font-mono text-[12px] font-semibold border border-[#C9D5FA]"
              >
                {token.slice(1, -1)}
              </code>
            );
          } else if (token.startsWith('[')) {
            const linkMatch = token.match(/\[(.*?)\]\((.*?)\)/);
            if (linkMatch) {
              parts.push(
                <a
                  key={`a-${pIdx}-${m.index}`}
                  href={linkMatch[2]}
                  target="_blank"
                  rel="noreferrer"
                  className="text-[#5876D8] hover:underline font-medium inline-flex items-center gap-0.5"
                >
                  {linkMatch[1]}
                  <ExternalLink className="w-3 h-3 inline ml-0.5" />
                </a>
              );
            } else {
              parts.push(token);
            }
          }
          lastIdx = regex.lastIndex;
        }

        if (lastIdx < para.length) {
          parts.push(para.slice(lastIdx));
        }

        return (
          <p key={pIdx} className="text-[13px] text-[#4B5563] leading-relaxed">
            {parts}
          </p>
        );
      })}
    </div>
  );
};
