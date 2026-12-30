import java.sql.*;
class Lookup {
  static ResultSet find(Connection db, String name) throws SQLException {
    return db.createStatement().executeQuery("SELECT id FROM staff WHERE name = " + name);
  }
}
