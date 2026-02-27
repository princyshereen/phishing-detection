document.addEventListener('DOMContentLoaded', () => {
    const tabs = document.querySelectorAll('.tab-btn');
    const urlInputGroup = document.getElementById('url-input_group');
    const messageInputGroup = document.getElementById('message-input_group');
    const analyzeBtn = document.getElementById('analyze-btn');
    const resultSection = document.getElementById('result-section');
    const statusIcon = document.getElementById('status-icon');
    const statusText = document.getElementById('status-text');
    const riskScore = document.getElementById('risk-score');
    const scoreBar = document.getElementById('score-bar');
    const reasonsList = document.getElementById('reasons-list');

    let currentAnalysisType = 'url';

    // Tab Switching Logic
    tabs.forEach(tab => {
        tab.addEventListener('click', () => {
            tabs.forEach(t => t.classList.remove('active'));
            tab.classList.add('active');
            currentAnalysisType = tab.dataset.tab;

            // Show/Hide Inputs based on selection
            if (currentAnalysisType === 'url') {
                urlInputGroup.classList.remove('hidden');
                messageInputGroup.classList.add('hidden');
            } else if (currentAnalysisType === 'message') {
                urlInputGroup.classList.add('hidden');
                messageInputGroup.classList.remove('hidden');
            } else {
                urlInputGroup.classList.remove('hidden');
                messageInputGroup.classList.remove('hidden');
            }

            // Hide previous results
            resultSection.classList.add('hidden');
        });
    });

    // Analyze Button Logic
    analyzeBtn.addEventListener('click', async () => {
        const url = document.getElementById('url').value;
        const message = document.getElementById('message').value;

        // Basic client-side validation
        if (currentAnalysisType === 'url' && !url) {
            alert('Please enter a URL');
            return;
        }
        if (currentAnalysisType === 'message' && !message) {
            alert('Please enter a message');
            return;
        }
        if (currentAnalysisType === 'both' && (!url || !message)) {
            alert('Please enter both URL and Message');
            return;
        }

        // Loading State
        analyzeBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Analyzing...';
        analyzeBtn.disabled = true;

        try {
            const response = await fetch('/api/analyze', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    type: currentAnalysisType,
                    url: url,
                    message: message
                })
            });

            const data = await response.json();

            if (response.ok) {
                displayResults(data);
            } else {
                alert(data.error || 'An error occurred during analysis');
            }

        } catch (error) {
            console.error('Error:', error);
            alert('Failed to connect to the server');
        } finally {
            analyzeBtn.innerHTML = '<span>Analyze Threat</span><i class="fa-solid fa-magnifying-glass-chart"></i>';
            analyzeBtn.disabled = false;
        }
    });

    function displayResults(data) {
        resultSection.classList.remove('hidden');

        // Status and Score
        statusText.textContent = `Status: ${data.status}`;
        riskScore.textContent = data.score;

        const isSafe = data.status === 'SAFE';
        statusText.className = isSafe ? 'status-safe' : 'status-phishing';

        // Update Icon
        statusIcon.className = isSafe ? 'status-safe' : 'status-phishing';
        statusIcon.innerHTML = isSafe
            ? '<i class="fa-solid fa-check-circle"></i>'
            : '<i class="fa-solid fa-triangle-exclamation"></i>';

        // Score Bar
        // Assuming max score around 10 for visualization scaling, though effectively anything >= 4 is bad
        const percentage = Math.min((data.score / (data.threshold * 2)) * 100, 100);
        scoreBar.style.width = `${percentage}%`;
        scoreBar.style.backgroundColor = isSafe ? 'var(--success-color)' : 'var(--danger-color)';

        // Reasons
        reasonsList.innerHTML = '';
        if (data.reasons && data.reasons.length > 0) {
            data.reasons.forEach(reason => {
                const li = document.createElement('li');
                li.innerHTML = `<i class="fa-solid fa-circle-exclamation"></i> ${reason}`;
                reasonsList.appendChild(li);
            });
        } else {
            const li = document.createElement('li');
            li.innerHTML = '<i class="fa-solid fa-shield-check"></i> No suspicious indicators found.';
            li.style.borderLeftColor = 'var(--success-color)';
            reasonsList.appendChild(li);
        }

        // Scroll to results
        resultSection.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
});
