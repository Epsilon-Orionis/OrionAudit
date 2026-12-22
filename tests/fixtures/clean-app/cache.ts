// Safe Redis Lua script eval + RegExp.exec + empty innerHTML reset
// Note: webhook documentation comment mentioning '/stripe/webhook' should never trigger HOOK-001
export class SafeHelpers {
  redis: { eval: (script: string, numKeys: number, key: string) => Promise<number> };
  constructor(redis: any) {
    this.redis = redis;
  }
  async increment(key: string) {
    return this.redis.eval("return redis.call('INCR', KEYS[1])", 1, key);
  }
  matchToken(input: string, suffix: string) {
    const m1 = new RegExp("^tok_").exec(input + suffix);
    const m2 = /abc/.exec(input + suffix);
    return [m1, m2];
  }
  clearContainer(el: HTMLElement) {
    el.innerHTML = "";
    el.innerHTML = '';
  }
}
