#!/usr/bin/env node
/*
 * Exporter checks against a model of the LS110 history pages: node tests/test_export.js
 *
 * The model follows the paging measured on firmware 1.2.3-cd on 2026-12-08:
 *   V?h=n   30 minutes starting 30*n minutes before the current minute
 *   V?w=n   48 ten-minute values starting 480*n minutes before the current slot
 *   V?d=n   the hours of the day n days ago; today holds the completed hours only
 *   V?m=n   the days of calendar month n; the current month ends at today
 * Every list ends with null, and "*" marks a slot without a value.
 * Wall-clock times are handled as UTC; the device sends no time zone either.
 */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const SOURCE = fs.readFileSync(path.join(__dirname, '..', 'energy-export.js'), 'utf8');

const MIN = 60000, TEN = 600000, HOUR = 3600000, DAY = 86400000;
const NOW = Date.UTC(2026, 11, 8, 14, 10, 45);

const iso = ms => new Date(ms).toISOString().slice(0, 19);
const csvTime = ms => iso(ms).replace('T', ' ');
const floor = (ms, unit) => Math.floor(ms / unit) * unit;

// Each slot has its own value, so a row under the wrong time is noticed.
const VALUE = {
  60: t => String((t / MIN) % 1000).padStart(5),
  600: t => String((t / TEN) % 1000).padStart(5),
  3600: t => String((t / HOUR) % 1000).padStart(5),
  86400: t => ((t / DAY) % 10 + ',' + String((t / DAY) % 1000).padStart(3, '0')).padStart(7),
};

const PAGES = ['V?h=1&f=j', 'V?h=2&f=j', 'V?w=1&f=j', 'V?w=2&f=j', 'V?w=3&f=j',
  'V?d=0&f=j', 'V?d=1&f=j', 'V?d=2&f=j', 'V?d=3&f=j', 'V?d=4&f=j', 'V?d=5&f=j', 'V?d=6&f=j',
  'V?m=1&f=j', 'V?m=2&f=j', 'V?m=3&f=j', 'V?m=4&f=j', 'V?m=5&f=j', 'V?m=6&f=j',
  'V?m=7&f=j', 'V?m=8&f=j', 'V?m=9&f=j', 'V?m=10&f=j', 'V?m=11&f=j', 'V?m=12&f=j'];

function makeDevice(options) {
  const dev = {
    now: options.now,
    step: options.step || 0,        // the clock moves this far after each request
    first: options.first || 0,      // slots that end before this time are empty
    fail: options.fail || null,     // this URL answers 500
    requests: [], errors: [], inFlight: 0, maxInFlight: 0,
  };

  function page(start, count, dt, unit, last) {
    const val = [];
    for (let i = 0; i < count; i++) {
      const t = start + i * dt * 1000;
      val.push(t + dt * 1000 <= dev.first || t >= last ? '*' : VALUE[dt](t));
    }
    val.push(null);
    return {un: unit, tm: iso(start), dt: dt, val: val};
  }

  function answer(url) {
    const match = /^V\?([hwdm])=(\d+)&f=j$/.exec(url);
    assert.ok(match, 'unexpected request ' + url);
    const n = Number(match[2]);
    const today = floor(dev.now, DAY);
    switch (match[1]) {
      case 'h':
        assert.ok(n >= 1 && n <= 2, url);
        return page(floor(dev.now, MIN) - 30 * n * MIN, 30, 60, 'l/h', Infinity);
      case 'w':
        assert.ok(n >= 1 && n <= 3, url);
        return page(floor(dev.now, TEN) - 480 * n * MIN, 48, 600, 'l/h', Infinity);
      case 'd':
        assert.ok(n <= 6, url);
        return page(today - n * DAY, n ? 24 : Math.floor((dev.now - today) / HOUR), 3600, 'l/h', Infinity);
      default: {
        assert.ok(n >= 1 && n <= 12, url);
        const date = new Date(dev.now);
        const year = date.getUTCFullYear() - (n > date.getUTCMonth() + 1 ? 1 : 0);
        const days = n === date.getUTCMonth() + 1 ? date.getUTCDate() : new Date(Date.UTC(year, n, 0)).getUTCDate();
        return page(Date.UTC(year, n - 1, 1), days, 86400, 'm3', today);
      }
    }
  }

  dev.fetch = function (url, init) {
    dev.requests.push(url);
    dev.maxInFlight = Math.max(dev.maxInFlight, ++dev.inFlight);
    return new Promise(function (resolve, reject) {
      setImmediate(function () {
        let body;
        try {
          assert.equal(init.cache, 'no-store');
          body = JSON.stringify(answer(url));
        } catch (err) {
          dev.errors.push(err);
          dev.inFlight--;
          reject(err);
          return;
        }
        dev.now += dev.step;
        if (url === dev.fail) {
          dev.inFlight--;
          resolve({ok: false, status: 500});
          return;
        }
        resolve({ok: true, status: 200, json: function () {
          return new Promise(function (done) {
            setImmediate(function () { dev.inFlight--; done(JSON.parse(body)); });
          });
        }});
      });
    });
  };
  return dev;
}

// The parts of a browser page the script touches.
function makePage(dev, ids) {
  const page = {files: [], alerts: [], labels: [], blobs: {}, revoked: [], links: {}};
  (ids || ['jc', 'jj']).forEach(function (id) {
    const link = {text: id === 'jc' ? 'CSV' : 'JSON', listeners: {}};
    Object.defineProperty(link, 'textContent', {
      get: () => link.text,
      set: function (value) { link.text = value; page.labels.push(value); },
    });
    link.addEventListener = function (name, fn) { link.listeners[name] = fn; };
    page.links[id] = link;
  });
  vm.runInNewContext(SOURCE, {
    document: {
      getElementById: id => page.links[id] || null,
      createElement: function (tag) {
        assert.equal(tag, 'a');
        return {click: function () {
          const blob = page.blobs[this.href];
          page.files.push({name: this.download, type: blob.type, text: blob.text});
        }};
      },
      body: {appendChild: function () {}, removeChild: function () {}},
    },
    fetch: dev.fetch,
    Blob: function (parts, options) { this.text = parts.join(''); this.type = options.type; },
    URL: {
      createObjectURL: function (blob) {
        const href = 'blob:' + Object.keys(page.blobs).length;
        page.blobs[href] = blob;
        return href;
      },
      revokeObjectURL: href => page.revoked.push(href),
    },
    alert: message => page.alerts.push(message),
    setTimeout: fn => fn(),
  }, {filename: 'energy-export.js'});

  page.click = async function (id) {
    const link = page.links[id];
    const label = link.textContent;
    let prevented = false;
    link.listeners.click({preventDefault: function () { prevented = true; }});
    assert.ok(prevented, 'the link must not navigate');
    assert.equal(link.textContent, 'Busy...');
    for (let i = 0; i < 100000 && link.textContent !== label; i++) {
      await new Promise(setImmediate);
    }
    assert.equal(link.textContent, label);
    assert.deepEqual(dev.errors, []);
    assert.equal(dev.inFlight, 0);
  };
  return page;
}

function parseCsv(text) {
  assert.ok(text.endsWith('\n'));
  const lines = text.slice(0, -1).split('\n');
  assert.equal(lines.shift(), 'resolution_seconds,time,unit,value');
  return lines.map(function (line) {
    const match = /^(\d+),(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),([^,"]+),"([^"]*)"$/.exec(line);
    assert.ok(match, 'malformed row: ' + line);
    return {dt: Number(match[1]), time: match[2], unit: match[3], value: match[4]};
  });
}

// The rows of one resolution must be exactly the slots first..last, in order.
function assertSeries(rows, dt, first, last, unit) {
  const got = rows.filter(row => row.dt === dt);
  const want = [];
  for (let t = first; t <= last; t += dt * 1000) {
    want.push({dt: dt, time: csvTime(t), unit: unit, value: VALUE[dt](t).trim()});
  }
  assert.deepEqual(got, want);
}

test('every page is requested, one at a time, newest first', async function () {
  const dev = makeDevice({now: NOW});
  await makePage(dev).click('jc');
  assert.deepEqual(dev.requests, PAGES);
  assert.equal(dev.maxInFlight, 1);
});

test('the CSV runs up to the newest value without a gap or a repeat', async function () {
  const first = Date.UTC(2026, 11, 7, 19, 10, 0);
  const dev = makeDevice({now: NOW, first: first});
  const page = makePage(dev);
  await page.click('jc');

  assert.deepEqual(page.alerts, []);
  assert.equal(page.files.length, 1);
  assert.equal(page.files[0].name, 'energy-history.csv');
  assert.equal(page.files[0].type, 'text/csv');
  assert.deepEqual(page.revoked, ['blob:0']);

  const rows = parseCsv(page.files[0].text);
  const minute = floor(NOW, MIN), ten = floor(NOW, TEN), day = floor(NOW, DAY);
  assertSeries(rows, 60, minute - 60 * MIN, minute - MIN, 'l/h');
  assertSeries(rows, 600, first, ten - TEN, 'l/h');
  assertSeries(rows, 3600, floor(first, HOUR), floor(NOW, HOUR) - HOUR, 'l/h');
  assertSeries(rows, 86400, day - DAY, day - DAY, 'm3');
  assert.equal(rows.length, 60 + 114 + 19 + 1);
  assert.deepEqual(rows.map(row => row.dt), rows.map(row => row.dt).sort((a, b) => a - b));
  assert.equal(new Set(rows.map(row => row.dt + ' ' + row.time)).size, rows.length);
  assert.ok(rows.every(row => row.value !== '' && row.value !== '*'));
  // The daily value has a decimal comma; it must stay one CSV field.
  assert.match(page.files[0].text, /\n86400,2026-12-07 00:00:00,m3,"\d,\d{3}"\n$/);
});

test('a full history gives sixty minutes, a day, a week and a year', async function () {
  const dev = makeDevice({now: NOW});
  const page = makePage(dev);
  await page.click('jc');
  const rows = parseCsv(page.files[0].text);
  const day = floor(NOW, DAY);
  assertSeries(rows, 60, floor(NOW, MIN) - 60 * MIN, floor(NOW, MIN) - MIN, 'l/h');
  assertSeries(rows, 600, floor(NOW, TEN) - 144 * TEN, floor(NOW, TEN) - TEN, 'l/h');
  assertSeries(rows, 3600, day - 6 * DAY, floor(NOW, HOUR) - HOUR, 'l/h');
  assertSeries(rows, 86400, Date.UTC(2026, 0, 1), day - DAY, 'm3');
});

test('time that passes during the export gives a repeat, never a gap', async function () {
  for (const step of [61000, 125000, 601000]) {
    const dev = makeDevice({now: NOW, step: step});
    const page = makePage(dev);
    await page.click('jc');
    const rows = parseCsv(page.files[0].text);
    for (const dt of [60, 600, 3600]) {
      const times = rows.filter(row => row.dt === dt).map(row => Date.parse(row.time.replace(' ', 'T') + 'Z'));
      assert.ok(times.length > 30, 'step ' + step + ' dt ' + dt);
      for (let i = 1; i < times.length; i++) {
        assert.equal(times[i] - times[i - 1], dt * 1000, 'step ' + step + ' dt ' + dt + ' row ' + i);
      }
    }
    rows.forEach(function (row) {
      const t = Date.parse(row.time.replace(' ', 'T') + 'Z');
      assert.equal(row.value, VALUE[row.dt](t).trim());
    });
    // The newest minute is the one before the first request, whatever came later.
    assert.equal(rows.filter(row => row.dt === 60).pop().time, csvTime(floor(NOW, MIN) - MIN));
  }
});

test('the JSON file holds the pages as read, in time order', async function () {
  const dev = makeDevice({now: NOW, step: 61000});
  const page = makePage(dev);
  await page.click('jj');
  assert.deepEqual(dev.requests, PAGES);
  assert.equal(page.files.length, 1);
  assert.equal(page.files[0].name, 'energy-history.json');
  assert.equal(page.files[0].type, 'application/json');
  const data = JSON.parse(page.files[0].text);
  assert.match(data.generated, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/);
  assert.equal(data.series.length, 24);
  assert.deepEqual(data.series.map(s => s.dt),
    [60, 60, 600, 600, 600].concat(Array(7).fill(3600), Array(12).fill(86400)));
  for (let i = 1; i < data.series.length; i++) {
    if (data.series[i].dt === data.series[i - 1].dt) {
      assert.ok(data.series[i].tm > data.series[i - 1].tm, 'page ' + i);
    }
  }
  // The pages overlap by the minute that passed between the two requests.
  assert.equal(data.series[0].tm, iso(floor(NOW, MIN) - 59 * MIN));
  assert.equal(data.series[1].tm, iso(floor(NOW, MIN) - 30 * MIN));
  assert.equal(data.series[0].val.length, 31);
  assert.equal(data.series[0].val[30], null);
});

test('a failed request stops the export and is reported', async function () {
  const dev = makeDevice({now: NOW, fail: 'V?w=2&f=j'});
  const page = makePage(dev);
  await page.click('jc');
  assert.deepEqual(dev.requests, PAGES.slice(0, 4));
  assert.deepEqual(page.alerts, ['Export failed: V?w=2&f=j: HTTP 500']);
  assert.deepEqual(page.files, []);
  assert.deepEqual(page.labels, ['Busy...', 'CSV']);
});

test('a page without the export links is left alone', function () {
  const dev = makeDevice({now: NOW});
  makePage(dev, []);
  assert.deepEqual(dev.requests, []);
});

test('the script holds no Dutch text or old name', function () {
  assert.doesNotMatch(SOURCE, /meetgegevens|bezig|mislukt|resolutie|tijd|eenheid|waarde|youless/i);
});
