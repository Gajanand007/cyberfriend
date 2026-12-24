(function (root) {
  const CF = root.CF, UI = CF.ui, { h, set } = UI, nav = document.getElementById('nav'), main = document.getElementById('main');
  const PAGES = [['convert', 'Convert'], ['investigate', 'Investigate'], ['malware', 'Malware'], ['toolkit', 'Toolkit'], ['scripts', 'Scripts'], ['formats', 'YAML / XML'], ['practice', 'Practice', () => UI.practiceCount()], ['cheats', 'Cheat sheet'], ['library', 'Library', () => UI.store.get('library', []).length || '']];
  const where = () => { const [p, s, x] = location.hash.slice(1).split('/'); return [UI.pages[p] ? p : 'convert', s, x]; };
  const dark = () => document.documentElement.dataset.theme ? document.documentElement.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  UI.nav = () => { const [cur] = where(); set(nav, h('div', { class: 'logo' }, 'Cyberfriend'), PAGES.map(([k, n, c]) => h('a', { href: '#' + k, 'aria-current': k === cur ? 'page' : null }, n, c && h('small', {}, c()))), h('div', { class: 'foot' }, h('span', {}, 'Everything you paste stays on this computer.'), h('button', { onclick: () => { const t = dark() ? 'light' : 'dark'; document.documentElement.dataset.theme = t; UI.store.set('theme', t); UI.nav(); } }, dark() ? 'Light mode' : 'Dark mode'))); };
  let last = null;
  const go = () => { if (location.hash === '#main') return; const [p, s, x] = where(); UI.nav(); UI.pages[p](main, s, x); document.title = (PAGES.find(x => x[0] === p) || [])[1] + ' - Cyberfriend'; if (last !== null && last !== location.hash) scrollTo(0, 0); last = location.hash; };
  addEventListener('hashchange', go); go();
})(globalThis);
