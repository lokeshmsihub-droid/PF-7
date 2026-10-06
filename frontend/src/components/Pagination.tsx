import React from 'react';
import { ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight } from 'lucide-react';

interface PaginationProps {
  currentPage: number;
  totalCount: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  onPageSizeChange?: (pageSize: number) => void;
  pageSizeOptions?: number[];
  itemLabel?: string;
}

export const Pagination: React.FC<PaginationProps> = ({
  currentPage,
  totalCount,
  pageSize,
  onPageChange,
  onPageSizeChange,
  pageSizeOptions = [10, 25, 50],
  itemLabel = 'items',
}) => {
  const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));
  const safeCurrentPage = Math.min(Math.max(1, currentPage), totalPages);

  const startIndex = totalCount === 0 ? 0 : (safeCurrentPage - 1) * pageSize + 1;
  const endIndex = Math.min(safeCurrentPage * pageSize, totalCount);

  // Generate page numbers with ellipsis
  const getPageNumbers = () => {
    const pages: (number | string)[] = [];
    if (totalPages <= 7) {
      for (let i = 1; i <= totalPages; i++) pages.push(i);
    } else {
      pages.push(1);
      if (safeCurrentPage > 3) pages.push('...');

      const start = Math.max(2, safeCurrentPage - 1);
      const end = Math.min(totalPages - 1, safeCurrentPage + 1);

      for (let i = start; i <= end; i++) {
        pages.push(i);
      }

      if (safeCurrentPage < totalPages - 2) pages.push('...');
      pages.push(totalPages);
    }
    return pages;
  };

  if (totalCount === 0) {
    return (
      <div className="flex items-center justify-between px-5 py-3 border-t border-[#E8E9ED] bg-white text-[12px] text-[#8B8F98]">
        <span>No {itemLabel} found</span>
        <span>Page 1 of 1</span>
      </div>
    );
  }

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 border-t border-[#E8E9ED] bg-white text-[12px] text-[#666A73]">
      {/* Left: Rows Per Page & Item Range */}
      <div className="flex items-center gap-4">
        {onPageSizeChange && (
          <div className="flex items-center gap-2">
            <span>Rows per page:</span>
            <select
              value={pageSize}
              onChange={(e) => {
                onPageSizeChange(Number(e.target.value));
                onPageChange(1);
              }}
              className="bg-[#FAFAFB] border border-[#E8E9ED] rounded px-2 py-1 text-[11px] font-medium text-[#24262B] focus:outline-none focus:border-[#5876D8] transition-colors"
            >
              {pageSizeOptions.map((opt) => (
                <option key={opt} value={opt}>
                  {opt}
                </option>
              ))}
            </select>
          </div>
        )}
        <span className="text-[#8B8F98]">
          Showing <span className="font-semibold text-[#24262B]">{startIndex}</span>–
          <span className="font-semibold text-[#24262B]">{endIndex}</span> of{' '}
          <span className="font-semibold text-[#24262B]">{totalCount}</span> {itemLabel}
        </span>
      </div>

      {/* Right: Current Page Display & Page Controls */}
      <div className="flex items-center gap-2">
        <span className="text-[#8B8F98] mr-1">
          Page <span className="font-semibold text-[#24262B]">{safeCurrentPage}</span> of{' '}
          <span className="font-semibold text-[#24262B]">{totalPages}</span>
        </span>

        {/* First Page */}
        <button
          onClick={() => onPageChange(1)}
          disabled={safeCurrentPage <= 1}
          title="First page"
          className="p-1 rounded border border-[#E8E9ED] disabled:opacity-30 disabled:cursor-not-allowed hover:bg-[#FAFAFB] text-[#24262B] transition-colors"
        >
          <ChevronsLeft className="w-3.5 h-3.5" />
        </button>

        {/* Previous Page */}
        <button
          onClick={() => onPageChange(Math.max(1, safeCurrentPage - 1))}
          disabled={safeCurrentPage <= 1}
          title="Previous page"
          className="p-1 rounded border border-[#E8E9ED] disabled:opacity-30 disabled:cursor-not-allowed hover:bg-[#FAFAFB] text-[#24262B] transition-colors"
        >
          <ChevronLeft className="w-3.5 h-3.5" />
        </button>

        {/* Numbered Page Badges */}
        <div className="flex items-center gap-1">
          {getPageNumbers().map((page, idx) =>
            typeof page === 'number' ? (
              <button
                key={`page-${page}`}
                onClick={() => onPageChange(page)}
                className={`min-w-[28px] h-7 px-2 rounded text-[11px] font-medium transition-all ${
                  page === safeCurrentPage
                    ? 'bg-[#5876D8] text-white font-semibold shadow-2xs'
                    : 'border border-[#E8E9ED] bg-white text-[#24262B] hover:bg-[#FAFAFB]'
                }`}
              >
                {page}
              </button>
            ) : (
              <span key={`dots-${idx}`} className="px-1 text-[#8B8F98]">
                ...
              </span>
            )
          )}
        </div>

        {/* Next Page */}
        <button
          onClick={() => onPageChange(Math.min(totalPages, safeCurrentPage + 1))}
          disabled={safeCurrentPage >= totalPages}
          title="Next page"
          className="p-1 rounded border border-[#E8E9ED] disabled:opacity-30 disabled:cursor-not-allowed hover:bg-[#FAFAFB] text-[#24262B] transition-colors"
        >
          <ChevronRight className="w-3.5 h-3.5" />
        </button>

        {/* Last Page */}
        <button
          onClick={() => onPageChange(totalPages)}
          disabled={safeCurrentPage >= totalPages}
          title="Last page"
          className="p-1 rounded border border-[#E8E9ED] disabled:opacity-30 disabled:cursor-not-allowed hover:bg-[#FAFAFB] text-[#24262B] transition-colors"
        >
          <ChevronsRight className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
};
