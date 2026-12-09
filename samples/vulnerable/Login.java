// Sample file with deliberate security mistakes. Do not copy this code.
import java.security.MessageDigest;
import java.sql.ResultSet;
import java.sql.Statement;

class Login {
    ResultSet find(Statement statement, String name) throws Exception {
        return statement.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }

    byte[] hash(String password) throws Exception {
        return MessageDigest.getInstance("MD5").digest(password.getBytes());
    }
}
