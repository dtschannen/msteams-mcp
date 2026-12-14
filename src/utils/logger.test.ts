/**
 * Unit tests for logger utilities.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { error, warn, info, debug, setLogLevel } from './logger.js';

describe('logger', () => {
  let consoleSpy: {
    error: ReturnType<typeof vi.spyOn>;
    warn: ReturnType<typeof vi.spyOn>;
    log: ReturnType<typeof vi.spyOn>;
    debug: ReturnType<typeof vi.spyOn>;
  };

  beforeEach(() => {
    consoleSpy = {
      error: vi.spyOn(console, 'error').mockImplementation(() => {}),
      warn: vi.spyOn(console, 'warn').mockImplementation(() => {}),
      log: vi.spyOn(console, 'log').mockImplementation(() => {}),
      debug: vi.spyOn(console, 'debug').mockImplementation(() => {}),
    };
    // Reset to default log level before each test
    setLogLevel('info');
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('error', () => {
    it('logs error messages with context', () => {
      error('test-context', 'Something went wrong');
      
      expect(consoleSpy.error).toHaveBeenCalledWith('[test-context] Something went wrong');
    });

    it('logs even when level is above error', () => {
      setLogLevel('error');
      
      error('context', 'error message');
      
      expect(consoleSpy.error).toHaveBeenCalled();
    });
  });

  describe('warn', () => {
    it('logs warning messages with context', () => {
      warn('test-context', 'This is a warning');
      
      expect(consoleSpy.warn).toHaveBeenCalledWith('[test-context] This is a warning');
    });

    it('does not log when level is error', () => {
      setLogLevel('error');
      
      warn('context', 'warning');
      
      expect(consoleSpy.warn).not.toHaveBeenCalled();
    });

    it('logs when level is warn', () => {
      setLogLevel('warn');
      
      warn('context', 'warning');
      
      expect(consoleSpy.warn).toHaveBeenCalled();
    });
  });

  describe('info', () => {
    it('logs info messages with context', () => {
      info('test-context', 'Information message');
      
      expect(consoleSpy.error).toHaveBeenCalledWith('[test-context] Information message');
    });

    it('does not log when level is warn', () => {
      setLogLevel('warn');
      
      info('context', 'info message');
      
      expect(consoleSpy.error).not.toHaveBeenCalled();
    });

    it('logs when level is info', () => {
      setLogLevel('info');
      
      info('context', 'info message');
      
      expect(consoleSpy.error).toHaveBeenCalled();
    });
  });

  describe('debug', () => {
    it('logs debug messages with context', () => {
      setLogLevel('debug');
      
      debug('test-context', 'Debug message');
      
      expect(consoleSpy.error).toHaveBeenCalledWith('[test-context] Debug message');
    });

    it('does not log when level is info', () => {
      setLogLevel('info');
      
      debug('context', 'debug message');
      
      expect(consoleSpy.error).not.toHaveBeenCalled();
    });

    it('logs when level is debug', () => {
      setLogLevel('debug');
      
      debug('context', 'debug message');
      
      expect(consoleSpy.error).toHaveBeenCalled();
    });
  });

  it('never writes to stdout, which is the MCP stdio channel', () => {
    setLogLevel('debug');

    error('c', 'e');
    warn('c', 'w');
    info('c', 'i');
    debug('c', 'd');

    expect(consoleSpy.log).not.toHaveBeenCalled();
    expect(consoleSpy.debug).not.toHaveBeenCalled();
    expect(consoleSpy.error).toHaveBeenCalledWith('[c] i');
    expect(consoleSpy.error).toHaveBeenCalledWith('[c] d');
  });

  describe('setLogLevel', () => {
    it('sets log level to error', () => {
      setLogLevel('error');
      
      error('c', 'error');
      warn('c', 'warn');
      info('c', 'info');
      debug('c', 'debug');
      
      expect(consoleSpy.error).toHaveBeenCalled();
      expect(consoleSpy.warn).not.toHaveBeenCalled();
      expect(consoleSpy.log).not.toHaveBeenCalled();
      expect(consoleSpy.debug).not.toHaveBeenCalled();
    });

    it('sets log level to warn', () => {
      setLogLevel('warn');
      
      error('c', 'error');
      warn('c', 'warn');
      info('c', 'info');
      debug('c', 'debug');
      
      expect(consoleSpy.error).toHaveBeenCalled();
      expect(consoleSpy.warn).toHaveBeenCalled();
      expect(consoleSpy.log).not.toHaveBeenCalled();
      expect(consoleSpy.debug).not.toHaveBeenCalled();
    });

    it('sets log level to info', () => {
      setLogLevel('info');
      
      error('c', 'error');
      warn('c', 'warn');
      info('c', 'info');
      debug('c', 'debug');
      
      expect(consoleSpy.error).toHaveBeenCalled();
      expect(consoleSpy.warn).toHaveBeenCalled();
      expect(consoleSpy.error).toHaveBeenCalled();
      expect(consoleSpy.debug).not.toHaveBeenCalled();
    });

    it('sets log level to debug', () => {
      setLogLevel('debug');
      
      error('c', 'error');
      warn('c', 'warn');
      info('c', 'info');
      debug('c', 'debug');
      
      expect(consoleSpy.error).toHaveBeenCalled();
      expect(consoleSpy.warn).toHaveBeenCalled();
      expect(consoleSpy.error).toHaveBeenCalled();
      expect(consoleSpy.error).toHaveBeenCalled();
    });

    it('logs info level when set to info', () => {
      // Set info level
      setLogLevel('info');
      
      info('c', 'test');
      debug('c', 'test');
      
      expect(consoleSpy.error).toHaveBeenCalled();
      expect(consoleSpy.debug).not.toHaveBeenCalled();
    });
  });
});

describe('getConfiguredLevel (module init from LOG_LEVEL)', () => {
  const original = process.env.LOG_LEVEL;

  afterEach(() => {
    if (original === undefined) {
      delete process.env.LOG_LEVEL;
    } else {
      process.env.LOG_LEVEL = original;
    }
    vi.resetModules();
    vi.restoreAllMocks();
  });

  it('honours a valid LOG_LEVEL (case-insensitive) at import time', async () => {
    process.env.LOG_LEVEL = 'DEBUG'; // upper-case exercises toLowerCase()
    vi.resetModules();
    const mod = await import('./logger.js');
    const debugSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    mod.debug('ctx', 'should be shown at debug level');

    expect(debugSpy).toHaveBeenCalledWith('[ctx] should be shown at debug level');
  });

  it('falls back to info when LOG_LEVEL is set but invalid', async () => {
    process.env.LOG_LEVEL = 'verbose'; // truthy but not a known level
    vi.resetModules();
    const mod = await import('./logger.js');
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    mod.info('ctx', 'info shows');
    mod.debug('ctx', 'debug hidden');

    expect(errorSpy).toHaveBeenCalledTimes(1);
    expect(errorSpy).toHaveBeenCalledWith('[ctx] info shows');
  });
});
