import java.sql.*;
class Lookup {
  static ResultSet find(Connection db, String name) throws SQLException {
    var statement = db.prepareStatement("SELECT id FROM staff WHERE name = ?");
    statement.setString(1, name);
    return statement.executeQuery();
  }
}
