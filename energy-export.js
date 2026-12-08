/*
 * Energy LS110 history exporter.
 *
 * Loaded by the firmware's Data page (/R) with a <script src> tag. The script
 * runs in the device's origin, so the relative V?... requests are same-origin.
 * They are sent one at a time: the LS110 handles one HTTP request at a time.
 * The data stays on the device; only the browser builds the CSV/JSON file.
 *
 * The history is paged and page 1 is the newest block:
 *   V?h=1..2    30 one-minute values each       (the last hour)
 *   V?w=1..3    48 ten-minute values each       (the last 24 hours)
 *   V?d=0..6    24 hourly values, 0 = today     (the last 7 days)
 *   V?m=1..12   daily values per calendar month
 * Each resolution is read newest page first, so a value that moves to the next
 * page between two requests is read twice rather than missed. The pages are
 * then put in time order; the CSV drops the repeated rows, the JSON file holds
 * the pages as read.
 */
(function () {
  'use strict';

  var pages = ['V?h=1&f=j', 'V?h=2&f=j', 'V?w=1&f=j', 'V?w=2&f=j', 'V?w=3&f=j'];
  for (var d = 0; d < 7; d++) pages.push('V?d=' + d + '&f=j');
  for (var m = 1; m <= 12; m++) pages.push('V?m=' + m + '&f=j');

  function stamp(base, seconds) {
    var p = base.split('T');
    var d = p[0].split('-').map(Number);
    var t = p[1].split(':').map(Number);
    var x = new Date(Date.UTC(d[0], d[1] - 1, d[2], t[0], t[1], t[2] + seconds));
    return x.toISOString().slice(0, 19).replace('T', ' ');
  }

  function quote(value) {
    return '"' + String(value).replace(/"/g, '""') + '"';
  }

  function save(name, text, type) {
    var blob = new Blob([text], {type: type});
    var link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = name;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(function () { URL.revokeObjectURL(link.href); }, 2000);
  }

  async function collect() {
    var out = [];
    for (var i = 0; i < pages.length; i++) {
      var response = await fetch(pages[i], {cache: 'no-store'});
      if (!response.ok) throw new Error(pages[i] + ': HTTP ' + response.status);
      out.push(await response.json());
    }
    // Finest resolution first, oldest page first.
    out.sort(function (a, b) {
      return a.dt - b.dt || (a.tm < b.tm ? -1 : a.tm > b.tm ? 1 : 0);
    });
    return out;
  }

  function toCsv(data) {
    var rows = ['resolution_seconds,time,unit,value'];
    var seen = {};
    data.forEach(function (r) {
      (r.val || []).forEach(function (v, i) {
        if (v === null || v === undefined) return;
        var text = String(v).trim();
        if (text === '' || text === '*') return;
        var time = stamp(r.tm, i * r.dt);
        var key = r.dt + ' ' + time;
        if (seen[key]) return;
        seen[key] = true;
        rows.push([r.dt, time, r.un, quote(text)].join(','));
      });
    });
    return rows.join('\n') + '\n';
  }

  async function exportFile(format, link) {
    var label = link.textContent;
    link.textContent = 'Busy...';
    try {
      var data = await collect();
      if (format === 'json') {
        save('energy-history.json',
             JSON.stringify({generated: new Date().toISOString(), series: data}, null, 1),
             'application/json');
      } else {
        save('energy-history.csv', toCsv(data), 'text/csv');
      }
    } catch (err) {
      alert('Export failed: ' + err.message);
    } finally {
      link.textContent = label;
    }
  }

  var csv = document.getElementById('jc');
  var json = document.getElementById('jj');
  if (csv) csv.addEventListener('click', function (e) {
    e.preventDefault();
    exportFile('csv', csv);
  });
  if (json) json.addEventListener('click', function (e) {
    e.preventDefault();
    exportFile('json', json);
  });
})();
