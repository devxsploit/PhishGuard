import { Finding, NormalizedUrl, ReputationState } from '../../types';

/**
 * Structured provider result. `clean` is only produced after a provider actually
 * answered; failures are `unavailable`, and a disabled/misconfigured provider is
 * `not_checked`. This prevents "no findings" from meaning both "clean" and "unknown".
 */
export interface ReputationCheck {
  findings: Finding[];
  state: ReputationState;
  checkedAt?: number;
  detail?: string;
}

export interface ReputationProvider {
  readonly id: string;
  readonly name: string;
  readonly isLocal: boolean;
  check(norm: NormalizedUrl): Promise<ReputationCheck>;
  /** Backwards-compatible helper returning only findings. */
  checkUrl(norm: NormalizedUrl): Promise<Finding[]>;
}
