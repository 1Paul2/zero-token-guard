import Anthropic from '@anthropic-ai/sdk';

// Each user types in their own key on the settings page.
export function clientFor(userKey: string) {
  return new Anthropic({ apiKey: userKey, dangerouslyAllowBrowser: true });
}
