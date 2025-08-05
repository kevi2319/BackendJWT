using Microsoft.AspNetCore.Identity;

namespace FrontEndJWT.Models
{
    public class AppUser : IdentityUser
    {
        public string FullName { get; set; }

    }
}