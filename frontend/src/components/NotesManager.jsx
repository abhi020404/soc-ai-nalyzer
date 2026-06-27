import React, { useState } from 'react';
import { MessageSquare, Code, FileText, Upload, Paperclip, Check, Loader } from 'lucide-react';

export default function NotesManager({ iocId, notes = [], attachments = [], onNoteAdded, onAttachmentUploaded }) {
  const [content, setContent] = useState('');
  const [noteType, setNoteType] = useState('comment'); // comment, yara, sigma, log_snippet
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [isUploading, setIsUploading] = useState(false);
  const [uploadError, setUploadError] = useState(null);

  const handleSubmitNote = async (e) => {
    e.preventDefault();
    if (!content.trim()) return;
    
    setIsSubmitting(true);
    try {
      const token = localStorage.getItem('token');
      const response = await fetch(`http://localhost:8000/api/ioc/${iocId}/notes`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify({ content, type: noteType })
      });
      
      if (response.ok) {
        const newNote = await response.json();
        onNoteAdded(newNote);
        setContent('');
      }
    } catch (err) {
      console.error(err);
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleFileUpload = async (e) => {
    const file = e.target.files[0];
    if (!file) return;

    setIsUploading(true);
    setUploadError(null);
    
    const formData = new FormData();
    formData.append('file', file);
    
    try {
      const token = localStorage.getItem('token');
      const response = await fetch(`http://localhost:8000/api/ioc/${iocId}/attachments`, {
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${token}`
        },
        body: formData
      });
      
      if (response.ok) {
        const newAttachment = await response.json();
        onAttachmentUploaded(newAttachment);
      } else {
        const errData = await response.json();
        setUploadError(errData.detail || "Upload failed");
      }
    } catch (err) {
      setUploadError("Network connection error");
    } finally {
      setIsUploading(false);
    }
  };

  // Helper formatting for file size
  const formatBytes = (bytes) => {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  };

  return (
    <div className="space-y-6">
      {/* 1. Add Note Form */}
      <form onSubmit={handleSubmitNote} className="space-y-3 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-sm">
        <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-400">Add Case Note / Rules</h4>
        
        {/* Toggle Types */}
        <div className="flex gap-2">
          {[
            { id: 'comment', label: 'Comment', icon: MessageSquare },
            { id: 'yara', label: 'YARA', icon: Code },
            { id: 'sigma', label: 'Sigma', icon: Code },
            { id: 'log_snippet', label: 'Log Snippet', icon: FileText },
          ].map(t => {
            const Icon = t.icon;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => setNoteType(t.id)}
                className={`flex items-center gap-1.5 px-3 py-1 rounded text-xs font-mono font-medium transition-all ${
                  noteType === t.id
                    ? 'bg-slate-900 dark:bg-slate-700 text-white shadow-sm'
                    : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 hover:bg-slate-200 dark:hover:bg-slate-700'
                }`}
              >
                <Icon size={12} /> {t.label}
              </button>
            )
          })}
        </div>

        <textarea
          value={content}
          onChange={(e) => setContent(e.target.value)}
          placeholder={
            noteType === 'yara' ? 'rule malicious_file { meta: ... strings: ... condition: ... }' :
            noteType === 'sigma' ? 'title: Detect Malicious Activity\nlogsource:\n  category: process_creation...' :
            'Describe analyst observations, containment outcomes, or campaign notes...'
          }
          rows={noteType === 'comment' ? 3 : 6}
          className="w-full text-sm rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-2.5 outline-none font-mono focus:border-slate-500"
        />

        <div className="flex justify-between items-center">
          {/* File attachment box */}
          <div className="relative">
            <label className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-850 hover:bg-slate-100 dark:hover:bg-slate-700 text-xs font-mono text-slate-500 cursor-pointer transition-all">
              {isUploading ? (
                <>
                  <Loader size={14} className="animate-spin text-slate-500" />
                  Uploading...
                </>
              ) : (
                <>
                  <Paperclip size={14} />
                  Attach Screenshot/PCAP
                </>
              )}
              <input
                type="file"
                className="hidden"
                onChange={handleFileUpload}
                disabled={isUploading}
              />
            </label>
          </div>

          <button
            type="submit"
            disabled={isSubmitting || !content.trim()}
            className="flex items-center gap-1 px-4 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-mono text-xs font-bold transition-all disabled:opacity-50"
          >
            {isSubmitting ? 'Posting...' : 'Post Note'}
          </button>
        </div>

        {uploadError && (
          <p className="text-[10px] font-mono text-red-500 mt-1">{uploadError}</p>
        )}
      </form>

      {/* 2. Attachments List */}
      {attachments.length > 0 && (
        <div className="space-y-2">
          <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-400">Investigative Evidence Files</h4>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
            {attachments.map(att => (
              <a
                key={att.id}
                href={`http://localhost:8000/uploads/${iocId}/${att.filename}`}
                target="_blank"
                rel="noreferrer"
                className="flex items-center justify-between p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900 hover:border-slate-400 dark:hover:border-slate-600 transition-all font-mono"
              >
                <div className="flex items-center gap-2 overflow-hidden">
                  <Upload size={14} className="text-slate-400 flex-shrink-0" />
                  <div className="overflow-hidden">
                    <span className="text-xs font-bold block truncate text-slate-800 dark:text-slate-200">{att.filename}</span>
                    <span className="text-[10px] text-slate-400">{formatBytes(att.file_size)}</span>
                  </div>
                </div>
                <span className="text-[9px] uppercase font-bold text-slate-400 px-1.5 py-0.5 rounded bg-slate-200 dark:bg-slate-800 ml-2">
                  {att.file_type}
                </span>
              </a>
            ))}
          </div>
        </div>
      )}

      {/* 3. Notes Stream */}
      <div className="space-y-4">
        <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-400">Analyst Stream</h4>
        
        {notes.length === 0 ? (
          <p className="text-xs text-slate-400 italic">No notes posted on this investigation record yet.</p>
        ) : (
          <div className="space-y-3">
            {notes.map(note => (
              <div key={note.id} className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900/60 overflow-hidden shadow-sm">
                {/* Note Header */}
                <div className="flex justify-between items-center bg-slate-50 dark:bg-slate-905 px-4 py-2 border-b border-slate-200 dark:border-slate-800">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-bold text-slate-800 dark:text-slate-200 font-mono">{note.author}</span>
                    <span className="text-[10px] text-slate-400">{note.created_at}</span>
                  </div>
                  
                  {/* Badge */}
                  <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase ${
                    note.type === 'yara' ? 'bg-red-500/10 text-red-500' :
                    note.type === 'sigma' ? 'bg-amber-500/10 text-amber-500' :
                    note.type === 'log_snippet' ? 'bg-blue-500/10 text-blue-500' :
                    'bg-slate-500/10 text-slate-500'
                  }`}>
                    {note.type}
                  </span>
                </div>

                {/* Note Content */}
                <div className="p-4">
                  {['yara', 'sigma', 'log_snippet'].includes(note.type) ? (
                    <pre className="text-[11px] font-mono bg-slate-950 text-emerald-400 p-3 rounded-lg border border-slate-800 overflow-x-auto selection:bg-emerald-800 selection:text-white">
                      <code>{note.content}</code>
                    </pre>
                  ) : (
                    <p className="text-sm leading-relaxed text-slate-700 dark:text-slate-300 break-words font-sans">{note.content}</p>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
