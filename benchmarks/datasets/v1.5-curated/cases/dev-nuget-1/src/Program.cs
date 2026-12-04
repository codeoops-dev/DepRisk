using Newtonsoft.Json;
using Microsoft.Data.SqlClient;
class P { static void Main() { JsonConvert.DeserializeObject("{}"); new SqlConnection().Open(); } }
