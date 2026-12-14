import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { classifyParameterName } from './parameter-analysis.js';

describe('Passive parameter classification', () => {
  it('classifies common input names without asserting exploitability', () => {
    const cases = [
      ['user_id', 'identifier'],
      ['page', 'pagination'],
      ['q', 'search'],
      ['return_to', 'redirect'],
      ['target_url', 'other'],
      ['url', 'url'],
      ['filename', 'file'],
      ['sort', 'filter'],
      ['api_key', 'sensitive'],
      ['custom_field', 'other'],
    ] as const;

    for (const [name, expected] of cases) {
      assert.equal(classifyParameterName(name), expected, name);
    }
  });

  it('matches case-insensitively and redacts secret-bearing names', () => {
    assert.equal(classifyParameterName('SESSION_ID'), 'sensitive');
    assert.equal(classifyParameterName('Access_Token'), 'sensitive');
    assert.equal(classifyParameterName('PAGE'), 'pagination');
  });
});
