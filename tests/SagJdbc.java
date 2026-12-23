import java.sql.DriverManager;
import java.sql.SQLException;

class SagJdbc {
    public static void main(String[] args) throws Exception {
        String url = "jdbc:postgresql://127.0.0.1:" + args[0]
            + "/sag_demo?sslmode=disable&assumeMinServerVersion=15&prepareThreshold=1&socketTimeout=5";
        try (var db = DriverManager.getConnection(url, "sag_agent", System.getenv("SAG_TEST_PASSWORD"));
             var read = db.prepareStatement("SELECT label FROM public.items WHERE id = ?");
             var write = db.prepareStatement("UPDATE public.items SET label = ? WHERE id = ?")) {
            if (!db.isValid(2) || db.getTransactionIsolation() != java.sql.Connection.TRANSACTION_READ_COMMITTED)
                throw new AssertionError("Connection validation failed");
            try (var dates = db.prepareStatement("SELECT id, DATE '2026-01-31' AS day FROM public.items WHERE id = ANY(?)")) {
                dates.setArray(1, db.createArrayOf("int4", new Integer[]{2}));
                try (var result = dates.executeQuery()) {
                    if (!result.next() || result.getInt(1) != 2 || !"2026-01-31".equals(result.getString(2)))
                        throw new AssertionError("Unexpected array or date result");
                }
            }
            for (int id = 1; id <= 2; id++) {
                read.setInt(1, id);
                try (var rows = read.executeQuery()) {
                    if (!rows.next() || !rows.getString(1).equals(id == 1 ? "one" : "two"))
                        throw new AssertionError("Wrong result");
                }
                write.setString(1, "forbidden");
                write.setInt(2, id);
                try {
                    write.executeUpdate();
                    throw new AssertionError("UPDATE succeeded");
                } catch (SQLException e) {
                    if (!"42501".equals(e.getSQLState()) || !e.getMessage().contains("SAG policy")) throw e;
                }
            }
        }
    }
}
