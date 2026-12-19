/**
 * StegoSmart AI - Client-side Interactive JavaScript
 * Handles drag-and-drop, message byte counts, password toggle, Chart.js visualizers, and sample loading.
 */

document.addEventListener('DOMContentLoaded', () => {
    initMessageCounters();
    initPasswordToggles();
    initDragAndDrop();
    initSampleSelectors();
    initMethodFilters();
});

// 1. Message Byte and Character Counter
function initMessageCounters() {
    const textAreas = document.querySelectorAll('.message-input-counter');
    textAreas.forEach(area => {
        const charDisplay = document.getElementById(area.dataset.charTarget || 'charCount');
        const byteDisplay = document.getElementById(area.dataset.byteTarget || 'byteCount');

        const updateCounts = () => {
            const val = area.value || '';
            const charCount = val.length;
            const byteCount = new TextEncoder().encode(val).length;

            if (charDisplay) charDisplay.textContent = charCount.toLocaleString();
            if (byteDisplay) byteDisplay.textContent = byteCount.toLocaleString();
        };

        area.addEventListener('input', updateCounts);
        updateCounts();
    });
}

// 2. Password Visibility Toggle
function initPasswordToggles() {
    const toggles = document.querySelectorAll('.toggle-password-btn');
    toggles.forEach(btn => {
        btn.addEventListener('click', () => {
            const targetId = btn.dataset.target;
            const input = document.getElementById(targetId);
            if (!input) return;

            if (input.type === 'password') {
                input.type = 'text';
                btn.innerHTML = '<i class="bi bi-eye-slash-fill"></i>';
            } else {
                input.type = 'password';
                btn.innerHTML = '<i class="bi bi-eye-fill"></i>';
            }
        });
    });
}

// 3. Drag and Drop Zone
function initDragAndDrop() {
    const dropzones = document.querySelectorAll('.dropzone-container');
    dropzones.forEach(zone => {
        const fileInput = zone.querySelector('input[type="file"]');
        const previewImg = document.getElementById(zone.dataset.previewTarget || 'imagePreview');
        const infoText = zone.querySelector('.dropzone-filename');

        if (!fileInput) return;

        zone.addEventListener('click', () => fileInput.click());

        ['dragenter', 'dragover'].forEach(eventName => {
            zone.addEventListener(eventName, (e) => {
                e.preventDefault();
                e.stopPropagation();
                zone.classList.add('drag-over');
            });
        });

        ['dragleave', 'drop'].forEach(eventName => {
            zone.addEventListener(eventName, (e) => {
                e.preventDefault();
                e.stopPropagation();
                zone.classList.remove('drag-over');
            });
        });

        zone.addEventListener('drop', (e) => {
            const dt = e.dataTransfer;
            const files = dt.files;
            if (files && files.length > 0) {
                fileInput.files = files;
                handleFileSelect(files[0], previewImg, infoText);
            }
        });

        fileInput.addEventListener('change', () => {
            if (fileInput.files && fileInput.files.length > 0) {
                handleFileSelect(fileInput.files[0], previewImg, infoText);
            }
        });
    });
}

function handleFileSelect(file, previewImg, infoText) {
    if (infoText) {
        infoText.textContent = `${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
        infoText.classList.remove('d-none');
    }
    if (previewImg && file.type.startsWith('image/')) {
        const reader = new FileReader();
        reader.onload = (e) => {
            previewImg.src = e.target.result;
            previewImg.classList.remove('d-none');
        };
        reader.readAsDataURL(file);
    }
}

// 4. Sample Image Selector Buttons
function initSampleSelectors() {
    const sampleBtns = document.querySelectorAll('.select-sample-btn');
    const sampleInput = document.getElementById('selectedSampleInput');
    const previewImg = document.getElementById('imagePreview');
    const infoText = document.querySelector('.dropzone-filename');

    sampleBtns.forEach(btn => {
        btn.addEventListener('click', (e) => {
            e.preventDefault();
            const sampleName = btn.dataset.sample;
            const sampleUrl = btn.dataset.url;

            if (sampleInput) sampleInput.value = sampleName;
            if (infoText) {
                infoText.textContent = `Selected Sample: ${sampleName}.png`;
                infoText.classList.remove('d-none');
            }
            if (previewImg && sampleUrl) {
                previewImg.src = sampleUrl;
                previewImg.classList.remove('d-none');
            }

            sampleBtns.forEach(b => b.classList.remove('active', 'btn-cyan'));
            btn.classList.add('active', 'btn-cyan');
        });
    });
}

// 5. Copy to Clipboard Utility
function copyTextToClipboard(elementId, btnElement) {
    const el = document.getElementById(elementId);
    if (!el) return;
    const text = el.value || el.innerText;
    navigator.clipboard.writeText(text).then(() => {
        if (btnElement) {
            const orig = btnElement.innerHTML;
            btnElement.innerHTML = '<i class="bi bi-check2"></i> Copied!';
            btnElement.classList.add('btn-success');
            setTimeout(() => {
                btnElement.innerHTML = orig;
                btnElement.classList.remove('btn-success');
            }, 2000);
        }
    });
}

// 6. Chart.js Renderers
window.renderHistogramChart = function(canvasId, labels, rData, gData, bData, grayData) {
    const ctx = document.getElementById(canvasId);
    if (!ctx) return;

    new Chart(ctx, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [
                {
                    label: 'Red Channel',
                    data: rData,
                    borderColor: 'rgba(239, 68, 68, 0.85)',
                    backgroundColor: 'rgba(239, 68, 68, 0.1)',
                    borderWidth: 1.5,
                    fill: false,
                    tension: 0.3,
                    pointRadius: 0
                },
                {
                    label: 'Green Channel',
                    data: gData,
                    borderColor: 'rgba(16, 185, 129, 0.85)',
                    backgroundColor: 'rgba(16, 185, 129, 0.1)',
                    borderWidth: 1.5,
                    fill: false,
                    tension: 0.3,
                    pointRadius: 0
                },
                {
                    label: 'Blue Channel',
                    data: bData,
                    borderColor: 'rgba(59, 130, 246, 0.85)',
                    backgroundColor: 'rgba(59, 130, 246, 0.1)',
                    borderWidth: 1.5,
                    fill: false,
                    tension: 0.3,
                    pointRadius: 0
                },
                {
                    label: 'Luminance',
                    data: grayData,
                    borderColor: 'rgba(203, 213, 225, 0.75)',
                    borderWidth: 1.5,
                    borderDash: [4, 4],
                    fill: false,
                    tension: 0.3,
                    pointRadius: 0
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    labels: { color: '#cbd5e1', font: { size: 11 } }
                }
            },
            scales: {
                x: {
                    grid: { color: 'rgba(255, 255, 255, 0.05)' },
                    ticks: { color: '#94a3b8', font: { size: 10 } }
                },
                y: {
                    grid: { color: 'rgba(255, 255, 255, 0.05)' },
                    ticks: { color: '#94a3b8', font: { size: 10 } }
                }
            }
        }
    });
};

window.renderRadarComparisonChart = function(canvasId, methods) {
    const ctx = document.getElementById(canvasId);
    if (!ctx) return;

    const colors = [
        { border: '#f59e0b', bg: 'rgba(245, 158, 11, 0.22)' },
        { border: '#fbbf24', bg: 'rgba(251, 191, 36, 0.22)' },
        { border: '#10b981', bg: 'rgba(16, 185, 129, 0.22)' },
        { border: '#d97706', bg: 'rgba(217, 119, 6, 0.22)' }
    ];

    const datasets = methods.map((m, idx) => {
        const c = colors[idx % colors.length];
        const cs = m.component_scores || {};
        return {
            label: m.method_name,
            data: [
                cs.capacity || 0,
                cs.quality || 0,
                cs.detectability || 0,
                cs.robustness || 0,
                cs.speed || 0
            ],
            borderColor: c.border,
            backgroundColor: c.bg,
            borderWidth: 2,
            pointBackgroundColor: c.border
        };
    });

    new Chart(ctx, {
        type: 'radar',
        data: {
            labels: ['Capacity', 'Image Quality', 'Detectability Resist.', 'Robustness', 'Speed'],
            datasets: datasets
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                r: {
                    angleLines: { color: 'rgba(255, 255, 255, 0.08)' },
                    grid: { color: 'rgba(255, 255, 255, 0.08)' },
                    pointLabels: { color: '#cbd5e1', font: { size: 11, weight: 'bold' } },
                    suggestedMin: 0,
                    suggestedMax: 100,
                    ticks: { color: '#64748b', backdropColor: 'transparent', stepSize: 20 }
                }
            },
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: { color: '#cbd5e1', font: { size: 11 } }
                }
            }
        }
    });
};

// 7. Method Category Filter for Dashboard
function initMethodFilters() {
    const filterBtns = document.querySelectorAll('.filter-pill-btn');
    const items = document.querySelectorAll('.method-grid-item');
    if (!filterBtns.length || !items.length) return;

    filterBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            const filter = btn.dataset.filter;
            filterBtns.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');

            items.forEach(item => {
                const cat = item.dataset.category;
                if (filter === 'all' || cat === filter) {
                    item.style.display = '';
                } else {
                    item.style.display = 'none';
                }
            });
        });
    });
}
