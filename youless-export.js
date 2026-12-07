/*
 * YouLess LS110 history exporter.
 *
 * Loaded by the firmware's Meetgegevens page (/R) with a <script src> tag.
 * The script runs in the device's origin, so the relative V?... requests are
 * same-origin. They are sent one at a time: the LS110 handles one HTTP
 * request at a time. The data stays on the device; only the browser builds
 * the CSV/JSON file.
 */
(function () {
  'use strict';

  var series = [
    'V?h=2&f=j',            // last 60 minutes, 1-minute buckets
    'V?w=3&f=j'             // last 24 hours, 10-minute buckets
  ];
  for (var d = 0; d < 7; d++) series.push('V?d=' + d + '&f=j');   // 7 x 24 hours
  for (var m = 1; m <= 12; m++) series.push('V?m=' + m + '&f=j'); // 12 x 31 days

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
    for (var i = 0; i < series.length; i++) {
      var response = await fetch(series[i], {cache: 'no-store'});
      if (!response.ok) throw new Error(series[i] + ': HTTP ' + response.status);
      out.push(await response.json());
    }
    return out;
  }

  async function exportFile(format, link) {
    var label = link.textContent;
    link.textContent = 'Bezig...';
    try {
      var data = await collect();
      if (format === 'json') {
        save('youless-meetgegevens.json',
             JSON.stringify({generated: new Date().toISOString(), series: data}, null, 1),
             'application/json');
      } else {
        var rows = ['resolutie_seconden,tijd,eenheid,waarde'];
        data.forEach(function (r) {
          (r.val || []).forEach(function (v, i) {
            if (v === null || v === undefined) return;
            var text = String(v).trim();
            if (text === '' || text === '*') return;
            rows.push([r.dt, stamp(r.tm, i * r.dt), r.un, quote(text)].join(','));
          });
        });
        save('youless-meetgegevens.csv', rows.join('\n') + '\n', 'text/csv');
      }
    } catch (err) {
      alert('Exporteren mislukt: ' + err.message);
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
