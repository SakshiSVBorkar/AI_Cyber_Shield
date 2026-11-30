// Tab switching
function switchTab(tabName, groupId) {
  const group = groupId || 'default';
  document.querySelectorAll(`[data-tab-group="${group}"]`).forEach(el => el.classList.remove('active'));
  document.querySelectorAll(`[data-tab-content-group="${group}"]`).forEach(el => el.classList.remove('active'));
  document.querySelector(`[data-tab-group="${group}"][data-tab="${tabName}"]`)?.classList.add('active');
  document.querySelector(`[data-tab-content-group="${group}"][data-tab-content="${tabName}"]`)?.classList.add('active');
}

// Auth tabs
function switchAuthTab(tab) {
  document.querySelectorAll('.auth-tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.auth-form').forEach(f => f.style.display = 'none');
  document.querySelector(`[data-auth="${tab}"]`).classList.add('active');
  document.getElementById(`${tab}-form`).style.display = 'block';
}

// File upload preview
function setupFileUpload(inputId, areaId) {
  const input = document.getElementById(inputId);
  const area = document.getElementById(areaId);
  if (!input || !area) return;
  area.addEventListener('click', () => input.click());
  area.addEventListener('dragover', e => { e.preventDefault(); area.style.borderColor = 'var(--accent)'; });
  area.addEventListener('dragleave', () => area.style.borderColor = '');
  area.addEventListener('drop', e => {
    e.preventDefault();
    area.style.borderColor = '';
    if (e.dataTransfer.files[0]) {
      input.files = e.dataTransfer.files;
      updateFileLabel(input, area);
    }
  });
  input.addEventListener('change', () => updateFileLabel(input, area));
}

function updateFileLabel(input, area) {
  if (input.files[0]) {
    const name = input.files[0].name;
    const size = (input.files[0].size / 1024).toFixed(1);
    area.innerHTML = `<div class="upload-icon">📎</div><p><strong style="color:var(--accent)">${name}</strong><br><span>${size} KB</span></p>`;
  }
}

// Animate numbers
function animateNumber(el, target, duration=1000) {
  let start = 0, step = target / (duration / 16);
  const timer = setInterval(() => {
    start = Math.min(start + step, target);
    el.textContent = Math.floor(start);
    if (start >= target) clearInterval(timer);
  }, 16);
}

// Risk bar animation
function animateRiskBar(fillEl, score, max=10) {
  const pct = Math.min((score / max) * 100, 100);
  setTimeout(() => { fillEl.style.width = pct + '%'; }, 100);
}

document.addEventListener('DOMContentLoaded', () => {
  // Animate stat numbers
  document.querySelectorAll('.stat-number[data-target]').forEach(el => {
    animateNumber(el, parseInt(el.dataset.target));
  });

  // Animate risk bars
  document.querySelectorAll('.risk-fill[data-score]').forEach(el => {
    animateRiskBar(el, parseInt(el.dataset.score));
  });

  // Setup file uploads
  setupFileUpload('file-input', 'file-upload-area');

  // Current page nav highlight
  const path = window.location.pathname;
  document.querySelectorAll('.nav-links a').forEach(a => {
    if (a.getAttribute('href') === path) a.classList.add('active');
  });
});
