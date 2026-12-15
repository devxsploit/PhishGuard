import { Finding, FindingCategory, FindingConfidence, FindingSeverity } from '../types';

/**
 * Per-rule documentation that the scoring engine cannot infer: which threat hypothesis
 * the rule supports and what it cannot establish. Confidence is derived from severity
 * for rules whose severity already expresses certainty, and overridden for factual
 * observations that carry no risk on their own.
 */
export interface RuleMetadata {
  category: FindingCategory;
  limitations: string;
  confidence?: FindingConfidence;
}

export const RULE_METADATA: Record<string, RuleMetadata> = {
  RESERVED_DOC_DESTINATION: {
    category: 'context',
    confidence: 'high',
    limitations:
      'This is a factual property of the address, not evidence of intent. Reserved documentation and testing ranges cannot host public phishing infrastructure, so no threat conclusion should be drawn from it.',
  },
  CREDENTIALS_IN_URL: {
    category: 'domain_structure',
    confidence: 'high',
    limitations:
      'The "@" userinfo trick is unambiguous in the URL, but it only describes how the address is written. The host after the "@" is the real destination and should be verified.',
  },
  RAW_IP_DESTINATION: {
    category: 'domain_structure',
    limitations:
      'Direct IP addresses are common for development hosts, routers, and some APIs. This rule is not evidence of phishing without corroborating page behaviour.',
  },
  EXCESSIVE_SUBDOMAINS: {
    category: 'domain_structure',
    limitations:
      'Multi-tier subdomains are also used by legitimate multi-tenant, regional, and content-delivery services.',
  },
  DEEP_SUBDOMAINS: {
    category: 'domain_structure',
    limitations:
      'Three subdomain levels are routine on corporate and cloud-hosted sites, so this is weak context on its own.',
  },
  SENSITIVE_KEYWORD_IN_SUBDOMAIN: {
    category: 'domain_structure',
    limitations:
      'Account and security wording is conventional on a brand-owned subdomain. This rule only applies under parent domains not listed in the curated brand table, and remains weak evidence.',
  },
  HIGH_RISK_TLD: {
    category: 'domain_structure',
    limitations:
      'Abuse rates by TLD are statistical. Many legitimate businesses use these suffixes, and most sites under them are harmless.',
  },
  PUNYCODE_ENCODED_HOST: {
    category: 'domain_structure',
    limitations:
      'Internationalized domain names are legitimate. Punycode is only a delivery mechanism for homograph attacks, so the decoded characters must be judged separately.',
  },
  LOOKALIKE_HOMOGLYPH: {
    category: 'brand_impersonation',
    confidence: 'high',
    limitations:
      'Character normalization can flag a domain that intentionally uses a non-Latin script. The evidence shows the exact confusable mapping that produced the match.',
  },
  LOOKALIKE_BRAND_IN_SUBDOMAIN: {
    category: 'brand_impersonation',
    limitations:
      'This compares hostname labels, not ownership or page identity. A site may legitimately discuss or reference a brand without impersonating it, which is why confidence varies with the hostname structure.',
  },
  LOOKALIKE_DECEPTIVE_COMBO: {
    category: 'brand_impersonation',
    limitations:
      'Some real businesses use words that overlap with brand names. The rule only raises confidence when security or account wording is combined with the brand.',
  },
  LOOKALIKE_TYPOSQUAT: {
    category: 'brand_impersonation',
    limitations:
      'Short domains can be one or two characters away from a brand by coincidence. This rule cannot confirm who registered or operates the domain.',
  },
  UNUSUAL_HOSTNAME_COMPLEXITY: {
    category: 'domain_structure',
    limitations:
      'Long or heavily hyphenated hostnames are common for legitimate descriptive and marketing domains.',
  },
  URL_SHORTENER_MASKING: {
    category: 'context',
    confidence: 'high',
    limitations:
      'A shortener hides the final destination until redirection. The underlying target is not evaluated here, and shorteners are widely used for legitimate sharing.',
  },
  UNUSUAL_PORT: {
    category: 'domain_structure',
    limitations:
      'Non-standard ports are used by development servers, dashboards, and internal tools. The observation does not indicate who operates the service.',
  },
  SUSPICIOUS_REDIRECT_PARAM: {
    category: 'domain_structure',
    limitations:
      'Open-redirect parameters are common in legitimate login and tracking flows. The redirect target is described, but the destination page itself is not inspected.',
  },
  INSECURE_HTTP_CREDENTIAL_FORM: {
    category: 'credential_theft',
    limitations:
      'Plain HTTP exposes traffic to interception regardless of intent. Conversely, HTTPS alone does not prove that a site is trustworthy.',
  },
  DOM_BRAND_HOST_MISMATCH: {
    category: 'brand_impersonation',
    confidence: 'high',
    limitations:
      'The claim is read from visible page text and the curated brand list. A page may legitimately mention a brand, so this finding is strongest when credential collection or coercion is also present.',
  },
  DOM_CROSS_ORIGIN_FORM_ACTION: {
    category: 'form_destination',
    limitations:
      'Many legitimate sites post forms to payment processors, support portals, registration services, or identity providers. Risk depends on whether credentials are collected and whether other deception signals exist.',
  },
  DOM_URGENT_DECEPTION_LANGUAGE: {
    category: 'social_engineering',
    limitations:
      'Security advisories and quoted examples can use similar wording. Code blocks, quotations, and recognised anti-abuse content are excluded, but the phrase match alone does not prove deceptive intent.',
  },
  DOM_UNENCRYPTED_PASSWORD_INPUT: {
    category: 'credential_theft',
    confidence: 'high',
    limitations:
      'This describes how credentials are transmitted, not who receives them. A password over HTTP is exposed on the network even on a legitimate site.',
  },
  DOM_PASSWORD_FIELD_ON_SUSPICIOUS_PAGE: {
    category: 'credential_theft',
    limitations:
      'A password field is normal on any login page. This finding is only raised when other deceptive indicators are already present.',
  },
  DOM_HIDDEN_IFRAME: {
    category: 'dom_behaviour',
    limitations:
      'Hidden frames are also used for analytics, bot detection, session keep-alive, and extension integration. The frame source is reported, but its contents are not inspected.',
  },
  DOM_INERT_SIMULATION_NOTICE: {
    category: 'context',
    confidence: 'high',
    limitations:
      'This only identifies the project’s own inert test fixture and does not describe the behaviour of a real website.',
  },
  LOCAL_THREAT_FEED_MATCH: {
    category: 'reputation',
    confidence: 'high',
    limitations:
      'The local feed is finite and versioned, so a match is meaningful but a missing match does not imply safety. The feed entry should be reviewed before treating the domain as confirmed malicious.',
  },
  EXTERNAL_SAFE_BROWSING_MATCH: {
    category: 'reputation',
    confidence: 'high',
    limitations:
      'A reputation match reflects the provider’s data at lookup time. The provider’s own coverage and freshness limits apply, and a clean lookup is not proof of safety.',
  },
  RECENTLY_REGISTERED_DOMAIN: {
    category: 'reputation',
    confidence: 'medium',
    limitations:
      'Legitimate new startups and campaign sites also have young registration dates. Domain age alone never proves malicious intent.',
  },
  NEWLY_REGISTERED_DOMAIN: {
    category: 'reputation',
    confidence: 'low',
    limitations:
      'A domain under 30 days old can belong to a brand-new legitimate site. This is only supporting context alongside deceptive behaviour.',
  },
  ML_PHISHING_PROBABILITY: {
    category: 'context',
    confidence: 'medium',
    limitations:
      'On-device logistic regression combines URL and DOM features probabilistically. It corroborates other observed indicators and is not standalone proof.',
  },
};

const CONFIDENCE_BY_SEVERITY: Record<FindingSeverity, FindingConfidence> = {
  critical: 'high',
  high: 'high',
  medium: 'medium',
  low: 'low',
  info: 'low',
};

export const CATEGORY_LABELS: Record<FindingCategory, string> = {
  domain_structure: 'Domain structure',
  brand_impersonation: 'Brand impersonation',
  credential_theft: 'Credential collection',
  social_engineering: 'Social engineering',
  form_destination: 'Form destination',
  dom_behaviour: 'Page behaviour',
  reputation: 'Reputation',
  context: 'Context',
};

/**
 * Attaches category, confidence, and documented limitations to every finding so the UI
 * never has to guess what a rule proves. Unknown rule ids still get a conservative
 * default instead of silently rendering an undocumented claim.
 */
export function annotateFindings(findings: Finding[]): Finding[] {
  return findings.map((finding) => {
    const meta = RULE_METADATA[finding.id];
    return {
      ...finding,
      category: meta?.category ?? 'context',
      confidence: meta?.confidence ?? CONFIDENCE_BY_SEVERITY[finding.severity],
      limitations:
        meta?.limitations ??
        'This rule has no documented limitation entry, so its evidence should be treated as incomplete.',
    };
  });
}
