const fs = require('fs');
const FormData = require('form-data');
const fetch = require('node-fetch');

async function testFileUpload() {
    try {
        console.log('🧪 Testing file upload directly...');
        
        // Create a test file
        const testContent = Buffer.from('This is a test file for malware analysis.');
        
        // Create form data
        const form = new FormData();
        form.append('file', testContent, {
            filename: 'test.txt',
            contentType: 'text/plain'
        });
        
        console.log('📤 Uploading to multi-engine analyze endpoint...');
        
        const response = await fetch('http://localhost:5001/api/multi-engine/analyze', {
            method: 'POST',
            body: form,
            headers: {
                ...form.getHeaders()
            }
        });
        
        console.log(`Response status: ${response.status}`);
        console.log(`Response headers:`, response.headers.raw());
        
        if (response.ok) {
            const result = await response.json();
            console.log('✅ Success!');
            console.log('Result:', JSON.stringify(result, null, 2));
        } else {
            const errorText = await response.text();
            console.log('❌ Error response:', errorText);
        }
        
    } catch (error) {
        console.log('❌ Test failed:', error.message);
    }
}

testFileUpload();