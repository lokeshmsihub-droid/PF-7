// Negative: Safe standard JSX interpolation
import React from 'react';

export default function UserProfile({ searchParams }) {
  const name = searchParams.name;
  return (
    <div>
      <h1>Profile: {name}</h1>
    </div>
  );
}
