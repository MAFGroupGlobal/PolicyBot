function login() {
    const email = document.getElementById('emailInput').value;
    
    if (!email) {
        showStatus(' Please enter your email', 'error');
        return;
    }
    
    showStatus('Checking authorization...', 'info');
    
    fetch('/login', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({email: email})
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            showStatus('Login successful! Redirecting...', 'success');
            setTimeout(() => location.reload(), 1000);
        } else {
            showStatus(data.error || 'Login failed', 'error');
        }
    })
    .catch(error => {
        showStatus('Connection error', 'error');
    });
}

let selectedFiles = [];

function handleFileSelect(event) {
    const files = Array.from(event.target.files);
    if (!files.length) return;
    
    selectedFiles = files;
    const fileUploadArea = document.getElementById('fileUploadArea');
    const filePreview = document.getElementById('filePreview');
    
    let previewHTML = '';
    files.forEach((file, index) => {
        const fileIcon = getFileIcon(file.type);
        const fileSize = (file.size / 1024 / 1024).toFixed(2) + ' MB';
        previewHTML += `
            <div style="margin-bottom: 8px; padding: 8px; background: rgba(255,255,255,0.1); border-radius: 6px;">
                <span>${fileIcon}</span>
                <strong>${file.name}</strong> (${fileSize})
            </div>
        `;
    });
    
    filePreview.innerHTML = previewHTML;
    fileUploadArea.style.display = 'block';
}

function removeFile() {
    selectedFiles = [];
    document.getElementById('fileUploadArea').style.display = 'none';
    document.getElementById('fileInput').value = '';
}

function getFileIcon(mimeType) {
    if (mimeType.startsWith('image/')) return 'IMG';
    if (mimeType.startsWith('video/')) return 'VID';
    if (mimeType.startsWith('audio/')) return 'AUD';
    if (mimeType.includes('pdf')) return 'PDF';
    if (mimeType.includes('presentation')) return 'PPT';
    if (mimeType.includes('document')) return 'DOC';
    if (mimeType.includes('spreadsheet') || mimeType.includes('excel') || mimeType.includes('csv')) return 'XLS';
    return 'FILE';
}

function sendMessage() {
    const input = document.getElementById('messageInput');
    const message = input.value.trim();
    
    if (!message && !selectedFiles.length) return;
    
    const urlRegex = /(https?:\/\/[^\s]+)/g;
    const urls = message.match(urlRegex);
    
    if (message) {
        addMessage(message, true);
    }
    if (selectedFiles.length) {
        const fileNames = selectedFiles.map(f => f.name).join(', ');
        addMessage(`Uploaded ${selectedFiles.length} files: ${fileNames}`, true);
    }
    
    input.value = '';
    
    const sendBtn = document.getElementById('sendBtn');
    sendBtn.disabled = true;
    sendBtn.textContent = 'Analyzing...';
    
    showProcessing();
    
    const formData = new FormData();
    if (message) formData.append('message', message);
    selectedFiles.forEach((file, index) => {
        formData.append(`file_${index}`, file);
    });
    if (urls) formData.append('urls', JSON.stringify(urls));
    
    fetch('/chat', {
        method: 'POST',
        body: formData
    })
    .then(response => response.json())
    .then(data => {
        hideProcessing();
        if (data.response) {
            addMessage(data.response, false);
        } else {
            addMessage('Error occurred', false);
        }
        
        sendBtn.disabled = false;
        sendBtn.textContent = 'Send';
        if (selectedFiles.length) removeFile();
    })
    .catch(error => {
        hideProcessing();
        addMessage('Connection error', false);
        sendBtn.disabled = false;
        sendBtn.textContent = 'Send';
    });
}

function addMessage(text, isUser) {
    const chatContainer = document.getElementById('chatContainer');
    const messageDiv = document.createElement('div');
    messageDiv.className = `message ${isUser ? 'user-message' : 'bot-message'}`;
    
    if (isUser) {
        messageDiv.textContent = text;
    } else {
        messageDiv.innerHTML = formatBotMessage(text);
    }
    
    chatContainer.appendChild(messageDiv);
    chatContainer.scrollTop = chatContainer.scrollHeight;
}

function showProcessing() {
    const chatContainer = document.getElementById('chatContainer');
    const processingDiv = document.createElement('div');
    processingDiv.className = 'message processing';
    processingDiv.id = 'processing';
    processingDiv.innerHTML = 'Policy compliance processing...';
    chatContainer.appendChild(processingDiv);
    chatContainer.scrollTop = chatContainer.scrollHeight;
}

function hideProcessing() {
    const processing = document.getElementById('processing');
    if (processing) {
        processing.parentNode.removeChild(processing);
    }
}

function formatBotMessage(text) {
    text = text.replace(/\n/g, '<br>');
    text = text.replace(/### (.+?)(?=<br>|$)/g, '<h3 style="color: #333; font-weight: 600; margin: 15px 0 10px 0; font-size: 14px;">$1</h3>');
    text = text.replace(/\*\*([^*]+)\*\*/g, '<strong style="color: #333; font-weight: 600;">$1</strong>');
    text = text.replace(/\* ([^<]+?)(?=<br>|$)/g, '<li style="margin: 5px 0; padding-left: 5px;">$1</li>');
    text = text.replace(/(<li[^>]*>.*?<\/li>)(?:\s*<br>\s*(<li[^>]*>.*?<\/li>))*/g, function(match) {
        return '<ul style="margin: 10px 0; padding-left: 20px;">' + match.replace(/<br>\s*/g, '') + '</ul>';
    });
    text = text.replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2" target="_blank" style="color: #4fc3f7; text-decoration: none; font-weight: bold;">$1</a>');
    text = text.replace(/\*\(Page (\d+)\)\*/g, '<span style="color: #666; font-size: 11px; font-style: italic; margin-left: 8px;">(Page $1)</span>');
    text = text.replace(/\[([^,]+), Page (\d+)\]/g, '<span style="color: #4fc3f7; font-weight: bold;">[$1, Page $2]</span>');
    
    var paragraphs = text.split(/<br>\s*<br>/g);
    text = paragraphs.map(function(para) {
        if (para.trim() && !para.includes('<h3') && !para.includes('<ul')) {
            return '<p style="margin: 10px 0; line-height: 1.6;">' + para.trim() + '</p>';
        }
        return para;
    }).join('');
    
    return text;
}

// Citation functions
function showCitation(citationId) {
    if (!window.citationData || !window.citationData[citationId]) return;
    
    const citation = window.citationData[citationId];
    
    // Navigate to PDF page in different tab
    if (citation.url && citation.page) {
        window.open(`${citation.url}#page=${citation.page}`, '_blank');
    } else if (citation.url) {
        window.open(citation.url, '_blank');
    }
}



function showStatus(message, type) {
    const statusDiv = document.getElementById('loginStatus');
    statusDiv.innerHTML = message;
    statusDiv.className = 'status-message status-' + type;
    statusDiv.style.display = 'block';
}

function logout() {
    window.location.href = '/logout';
}

function clearSession() {
    fetch('/clear_session', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'}
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            location.reload();
        }
    })
    .catch(error => {
        console.error('Error clearing session:', error);
    });
}

document.addEventListener('DOMContentLoaded', function() {
    const emailInput = document.getElementById('emailInput');
    const messageInput = document.getElementById('messageInput');
    
    if (emailInput) {
        emailInput.addEventListener('keypress', function(e) {
            if (e.key === 'Enter') {
                login();
            }
        });
    }
    
    if (messageInput) {
        messageInput.addEventListener('keypress', function(e) {
            if (e.key === 'Enter') {
                sendMessage();
            }
        });
    }
    
    // Initialize citation system
    window.citationData = {};
});