// Positive: Unsanitized input into dangerouslySetInnerHTML
import React from 'react';

export default function UserProfile({ searchParams }) {
  const bio = searchParams.bio;
  return (
    <div>
      <h1>Profile</h1>
      <div dangerouslySetInnerHTML={{ __html: bio }} />
    </div>
  );
}
