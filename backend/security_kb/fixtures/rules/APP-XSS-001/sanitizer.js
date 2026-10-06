// Sanitizer: DOMPurify cleanses rich HTML
import React from 'react';
import DOMPurify from 'dompurify';

export default function UserProfile({ searchParams }) {
  const bio = searchParams.bio;
  const cleanBio = DOMPurify.sanitize(bio);
  return (
    <div>
      <h1>Profile</h1>
      <div dangerouslySetInnerHTML={{ __html: cleanBio }} />
    </div>
  );
}
