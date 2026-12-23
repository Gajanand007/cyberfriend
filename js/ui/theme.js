/* runs before the page draws, so the right colours show from the start */
try { const t = localStorage.getItem('cf.theme'); if (t) document.documentElement.dataset.theme = JSON.parse(t); } catch (e) { /* storage is off */ }
