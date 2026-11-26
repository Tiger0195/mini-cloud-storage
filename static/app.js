const state = {
  access: localStorage.getItem('skysync_access') || '',
  refresh: localStorage.getItem('skysync_refresh') || '',
  user: JSON.parse(localStorage.getItem('skysync_user') || 'null'),
  page: 0,
  pageSize: 8,
  query: '',
  sort: 'created_at:desc',
  activeFile: null,
  register: false,
};
const $ = (selector) => document.querySelector(selector);
const authDialog = $('#authDialog');
let toastTimer;

function notify(message) {
  const toast = $('#toast');
  toast.textContent = message;
  toast.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove('show'), 2600);
}
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);
}
function sizeLabel(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1; }
  return `${value >= 10 ? value.toFixed(0) : value.toFixed(1)} ${units[unit]}`;
}
function fileKind(name) {
  const extension = name.split('.').pop().toLowerCase();
  if (['png', 'jpg', 'jpeg', 'gif', 'webp', 'svg'].includes(extension)) return ['image', '▧'];
  if (['mp4', 'mov', 'webm', 'mp3'].includes(extension)) return ['video', '▷'];
  if (['zip'].includes(extension)) return ['archive', '⇩'];
  if (['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx'].includes(extension)) return ['doc', '▤'];
  return ['', '≡'];
}
function storeSession(result) {
  state.access = result.access_token;
  state.refresh = result.refresh_token;
  state.user = result.user || state.user;
  localStorage.setItem('skysync_access', state.access);
  localStorage.setItem('skysync_refresh', state.refresh);
  localStorage.setItem('skysync_user', JSON.stringify(state.user));
}
function clearSession() {
  state.access = '';
  state.refresh = '';
  state.user = null;
  localStorage.removeItem('skysync_access');
  localStorage.removeItem('skysync_refresh');
  localStorage.removeItem('skysync_user');
}
async function api(path, options = {}, retry = true) {
  const headers = new Headers(options.headers || {});
  if (state.access) headers.set('Authorization', `Bearer ${state.access}`);
  const response = await fetch(path, { ...options, headers });
  if (response.status === 401 && retry && state.refresh && !path.includes('/auth/')) {
    const refreshResponse = await fetch('/api/auth/refresh', { method: 'POST', headers: { 'X-Refresh-Token': state.refresh } });
    if (refreshResponse.ok) {
      const refreshed = await refreshResponse.json();
      storeSession({ ...refreshed, user: state.user });
      return api(path, options, false);
    }
    clearSession();
    updateAccount();
  }
  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try { detail = (await response.json()).detail || detail; } catch { /* use status */ }
    throw new Error(detail);
  }
  return response;
}
function updateAccount() {
  $('#accountName').textContent = state.user ? state.user.email.split('@')[0] : 'Guest account';
  $('#accountEmail').textContent = state.user ? state.user.email : 'Sign in to sync';
  $('#logoutButton').style.visibility = state.user ? 'visible' : 'hidden';
}
function timeLabel(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return 'Just now';
  return new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' }).format(date);
}
function renderFiles(items, total) {
  const body = $('#filesBody');
  $('#fileCountPill').textContent = total;
  const pages = Math.max(1, Math.ceil(total / state.pageSize));
  $('#pageLabel').textContent = `${state.page + 1} / ${pages}`;
  $('#prevPage').disabled = state.page === 0;
  $('#nextPage').disabled = state.page + 1 >= pages;
  const first = total ? state.page * state.pageSize + 1 : 0;
  $('#resultsLabel').textContent = `Showing ${first}–${Math.min(first + items.length - 1, total)} of ${total} files`;
  if (!items.length) {
    body.innerHTML = `<tr><td colspan="4" class="empty-row">${state.query ? 'No files match your search.' : 'No files yet. Upload something to get started.'}</td></tr>`;
    return;
  }
  body.innerHTML = items.map((file) => {
    const [kind, icon] = fileKind(file.name);
    return `<tr><td class="name-cell"><span class="file-name-wrap"><span class="file-icon ${kind}">${icon}</span><span>${escapeHtml(file.name)}</span></span></td><td>${sizeLabel(file.size)}</td><td>${timeLabel(file.created_at)}</td><td><span class="row-actions"><button class="row-action download-action" data-id="${escapeHtml(file.id)}" title="Download" aria-label="Download ${escapeHtml(file.name)}">↓</button><button class="row-action share-action" data-id="${escapeHtml(file.id)}" data-name="${escapeHtml(file.name)}" title="Create share link" aria-label="Share ${escapeHtml(file.name)}">↗</button><button class="row-action delete-action" data-id="${escapeHtml(file.id)}" data-name="${escapeHtml(file.name)}" title="Delete" aria-label="Delete ${escapeHtml(file.name)}">×</button></span></td></tr>`;
  }).join('');
  body.querySelectorAll('.download-action').forEach((button) => button.addEventListener('click', () => downloadFile(button.dataset.id)));
  body.querySelectorAll('.share-action').forEach((button) => button.addEventListener('click', () => openShare(button.dataset.id, button.dataset.name)));
  body.querySelectorAll('.delete-action').forEach((button) => button.addEventListener('click', () => removeFile(button.dataset.id, button.dataset.name)));
}
async function loadFiles() {
  if (!state.user) {
    renderFiles([], 0);
    $('#quickList').innerHTML = '<div class="empty-small">Sign in to see recent files.</div>';
    $('#activityList').innerHTML = '<div class="activity-empty">Activity appears as you upload, download, and share files.</div>';
    return;
  }
  const [sort, order] = state.sort.split(':');
  const params = new URLSearchParams({ q: state.query, sort, order, limit: String(state.pageSize), offset: String(state.page * state.pageSize) });
  try {
    const response = await api(`/api/files?${params}`);
    const data = await response.json();
    renderFiles(data.items, data.total);
    const used = data.storage_used;
    const quota = data.storage_quota;
    const ratio = quota ? Math.min(100, (used / quota) * 100) : 0;
    $('#storageUsed').innerHTML = `${sizeLabel(used)} <small>used</small>`;
    $('#storageQuota').textContent = `of ${sizeLabel(quota)}`;
    $('#storagePercent').textContent = `${ratio.toFixed(1)}% used`;
    $('#usageFill').style.width = `${ratio}%`;
    $('#fileCount').textContent = `${data.total} ${data.total === 1 ? 'file' : 'files'}`;
    $('#availableSpace').textContent = sizeLabel(Math.max(0, quota - used));
    $('#quickList').innerHTML = data.items.slice(0, 3).map((file) => {
      const [, icon] = fileKind(file.name);
      return `<div class="quick-file"><span class="file-glyph">${icon}</span><span class="quick-file-info"><strong>${escapeHtml(file.name)}</strong><small>${timeLabel(file.created_at)}</small></span><span class="quick-size">${sizeLabel(file.size)}</span></div>`;
    }).join('') || '<div class="empty-small">No recent files yet.</div>';
    $('#activityList').innerHTML = data.items.slice(0, 4).map((file) => `<div class="activity-row"><span class="activity-icon">↑</span><div><strong>${escapeHtml(file.name)} uploaded</strong><small>${timeLabel(file.created_at)} · ${sizeLabel(file.size)}</small></div></div>`).join('') || '<div class="activity-empty">Upload your first file to see activity.</div>';
  } catch (error) {
    notify(error.message);
  }
}
async function downloadFile(id) {
  try {
    const response = await api(`/api/files/${encodeURIComponent(id)}/download`);
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = response.headers.get('content-disposition')?.match(/filename="?([^";]+)"?/)?.[1] || 'download';
    link.click();
    URL.revokeObjectURL(url);
  } catch (error) { notify(error.message); }
}
async function removeFile(id, name) {
  if (!confirm(`Delete “${name}”?`)) return;
  try {
    await api(`/api/files/${encodeURIComponent(id)}`, { method: 'DELETE' });
    notify('File deleted');
    await loadFiles();
  } catch (error) { notify(error.message); }
}
function openShare(id, name) {
  state.activeFile = id;
  $('#shareFileName').textContent = name;
  $('#shareResult').textContent = '';
  $('#shareDialog').showModal();
}
async function createShare() {
  if (!state.activeFile) return;
  try {
    const response = await api(`/api/files/${encodeURIComponent(state.activeFile)}/shares`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ expires_in_hours: Number($('#shareExpiry').value) }),
    });
    const share = await response.json();
    const link = new URL(share.url, location.origin).href;
    $('#shareResult').innerHTML = `<a href="${escapeHtml(link)}" target="_blank" rel="noopener">${escapeHtml(link)}</a>`;
    await navigator.clipboard?.writeText(link).catch(() => {});
    notify('Secure link created and copied');
  } catch (error) { notify(error.message); }
}
function uploadMap() {
  try { return JSON.parse(localStorage.getItem('skysync_uploads') || '{}'); } catch { return {}; }
}
function saveUploadMap(map) { localStorage.setItem('skysync_uploads', JSON.stringify(map)); }
async function hashChunk(buffer) {
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}
async function uploadFile(file) {
  if (!state.user) { state.register = false; $('#authTitle').textContent = 'Sign in'; authDialog.showModal(); notify('Sign in before uploading'); return; }
  const map = uploadMap();
  const fingerprint = `${file.name}:${file.size}:${file.lastModified}`;
  let uploadId = map[fingerprint];
  try {
    let status;
    if (uploadId) {
      try { status = await (await api(`/api/uploads/${encodeURIComponent(uploadId)}`)).json(); }
      catch { delete map[fingerprint]; uploadId = null; }
    }
    if (!uploadId) {
      const response = await api('/api/uploads', {
        method: 'POST', headers: { 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() },
        body: JSON.stringify({ name: file.name, size: file.size }),
      });
      const started = await response.json();
      uploadId = started.upload_id;
      status = { chunk_size: started.chunk_size, chunk_count: started.chunk_count, uploaded_parts: [] };
      map[fingerprint] = uploadId;
      saveUploadMap(map);
    }
    const chunkSize = status.chunk_size;
    const done = new Set(status.uploaded_parts);
    const uploadButton = $('#uploadButton');
    uploadButton.disabled = true;
    for (let part = 0; part < status.chunk_count; part += 1) {
      if (done.has(part)) continue;
      const chunk = file.slice(part * chunkSize, Math.min(file.size, (part + 1) * chunkSize));
      const bytes = await chunk.arrayBuffer();
      await api(`/api/uploads/${encodeURIComponent(uploadId)}/chunks/${part}`, {
        method: 'PUT', headers: { 'Content-Type': 'application/octet-stream', 'X-Chunk-Sha256': await hashChunk(bytes) }, body: bytes,
      });
      uploadButton.innerHTML = `<span>↑</span> ${Math.round(((part + 1) / status.chunk_count) * 100)}%`;
    }
    await api(`/api/uploads/${encodeURIComponent(uploadId)}/complete`, { method: 'POST' });
    delete map[fingerprint];
    saveUploadMap(map);
    notify(`${file.name} uploaded`);
    await loadFiles();
  } catch (error) {
    notify(`${file.name}: ${error.message}`);
  } finally {
    $('#uploadButton').disabled = false;
    $('#uploadButton').innerHTML = '<span>＋</span> Upload files';
  }
}
function setAuthMode(register) {
  state.register = register;
  $('#authTitle').textContent = register ? 'Create account' : 'Sign in';
  $('#authSwitchCopy').textContent = register ? 'Already have an account?' : 'New to SkySync?';
  $('#authSwitch').textContent = register ? 'Sign in' : 'Create an account';
  $('#authForm button').innerHTML = register ? 'Create account <span>→</span>' : 'Continue <span>→</span>';
  $('#authForm input[name="password"]').autocomplete = register ? 'new-password' : 'current-password';
  $('#authError').textContent = '';
}
async function submitAuth(event) {
  event.preventDefault();
  const data = Object.fromEntries(new FormData(event.currentTarget).entries());
  try {
    const response = await fetch(state.register ? '/api/auth/register' : '/api/auth/login', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.detail || 'Unable to sign in');
    storeSession(result);
    updateAccount();
    authDialog.close();
    notify(state.register ? 'Account created' : 'Signed in');
    await loadFiles();
  } catch (error) { $('#authError').textContent = error.message; }
}
async function logout() {
  if (!state.user) { setAuthMode(false); authDialog.showModal(); return; }
  try {
    await api('/api/auth/logout', { method: 'POST', headers: { 'X-Refresh-Token': state.refresh } }, false);
  } catch { /* local sign-out remains available */ }
  clearSession();
  updateAccount();
  await loadFiles();
  notify('Signed out');
}

$('#accountButton').addEventListener('click', () => { setAuthMode(false); authDialog.showModal(); });
$('#authSwitch').addEventListener('click', () => setAuthMode(!state.register));
$('#authForm').addEventListener('submit', submitAuth);
$('#logoutButton').addEventListener('click', logout);
$('#createShareButton').addEventListener('click', createShare);
$('#shareInfo').addEventListener('click', () => notify('Links expire in up to 7 days and can be revoked by the owner.'));
$('#uploadButton').addEventListener('click', () => $('#fileInput').click());
$('#fileInput').addEventListener('change', async (event) => {
  for (const file of event.target.files) await uploadFile(file);
  event.target.value = '';
});
$('#dropZone').addEventListener('click', (event) => { if (!event.target.closest('input')) $('#fileInput').click(); });
$('#dropZone').addEventListener('dragover', (event) => { event.preventDefault(); $('#dropZone').classList.add('dragging'); });
$('#dropZone').addEventListener('dragleave', () => $('#dropZone').classList.remove('dragging'));
$('#dropZone').addEventListener('drop', async (event) => {
  event.preventDefault();
  $('#dropZone').classList.remove('dragging');
  for (const file of event.dataTransfer.files) await uploadFile(file);
});
$('#searchInput').addEventListener('input', (event) => {
  clearTimeout(window.searchTimer);
  window.searchTimer = setTimeout(() => { state.query = event.target.value.trim(); state.page = 0; loadFiles(); }, 180);
});
$('#sortSelect').addEventListener('change', (event) => { state.sort = event.target.value; state.page = 0; loadFiles(); });
$('#prevPage').addEventListener('click', () => { state.page = Math.max(0, state.page - 1); loadFiles(); });
$('#nextPage').addEventListener('click', () => { state.page += 1; loadFiles(); });
document.addEventListener('keydown', (event) => {
  if (event.key === '/' && !['INPUT', 'TEXTAREA'].includes(document.activeElement.tagName)) { event.preventDefault(); $('#searchInput').focus(); }
});
updateAccount();
loadFiles();
