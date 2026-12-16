// TrapGuard Chrome/Firefox MV3 Extension Service Worker (#916)
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: 'trapguard-lookup-ip',
    title: 'Check IP on TrapGuard Firewall',
    contexts: ['selection'],
  });
});

chrome.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId !== 'trapguard-lookup-ip') return;
  const ip = (info.selectionText || '').trim();
  if (/^[0-9a-fA-F:.]{3,45}$/.test(ip)) {
    chrome.tabs.create({ url: `https://trapguardfirewall.com/ip/${encodeURIComponent(ip)}` });
  }
});
