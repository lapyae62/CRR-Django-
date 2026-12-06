import { usePreferences } from '../context/PreferencesContext';

export function paginateList(items, page, pageSize = 10) {
  const total_items = items.length;
  const total_pages = Math.max(1, Math.ceil(total_items / pageSize));
  const safePage = Math.min(Math.max(1, page), total_pages);
  const start = (safePage - 1) * pageSize;
  return {
    items: items.slice(start, start + pageSize),
    pagination: {
      page: safePage,
      page_size: pageSize,
      total_pages,
      total_items,
    },
  };
}

export default function PaginationBar({ pagination, onPageChange }) {
  const { t } = usePreferences();
  if (!pagination || pagination.total_items === 0) return null;

  const { page, total_pages, total_items } = pagination;
  return (
    <div
      style={{
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        marginTop: '1rem',
        gap: '1rem',
        flexWrap: 'wrap',
      }}
    >
      <span className="muted">
        {t('page_of', { page, total_pages, total_items })}
      </span>
      <div className="actions-row">
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          disabled={page <= 1}
          onClick={() => onPageChange(page - 1)}
        >
          {t('previous')}
        </button>
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          disabled={page >= total_pages}
          onClick={() => onPageChange(page + 1)}
        >
          {t('next')}
        </button>
      </div>
    </div>
  );
}
