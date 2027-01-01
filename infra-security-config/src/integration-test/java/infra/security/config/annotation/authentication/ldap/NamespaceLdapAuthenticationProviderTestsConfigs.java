/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.config.annotation.authentication.ldap;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.crypto.bcrypt.BCryptPasswordEncoder;
import infra.security.ldap.userdetails.LdapAuthoritiesPopulator;
import infra.security.ldap.userdetails.PersonContextMapper;

/**
 * @author Rob Winch
 *
 */
public class NamespaceLdapAuthenticationProviderTestsConfigs {

	@Configuration
	@EnableWebSecurity
	static class LdapAuthenticationProviderConfig {

		@Autowired
		void configure(AuthenticationManagerBuilder auth) throws Exception {
			// @formatter:off
			auth
				.ldapAuthentication()
					.groupSearchBase("ou=groups")
					.userDnPatterns("uid={0},ou=people");
			// @formatter:on
		}

	}

	@Configuration
	@EnableWebSecurity
	static class CustomLdapAuthenticationProviderConfig {

		@Autowired
		void configure(AuthenticationManagerBuilder auth) throws Exception {
			// @formatter:off
			auth
				.ldapAuthentication()
					.groupRoleAttribute("cn")
					.groupSearchBase("ou=groups")
					.groupSearchFilter("(member={0})")
					.rolePrefix("PREFIX_")
					.userDetailsContextMapper(new PersonContextMapper())
					.userDnPatterns("uid={0},ou=people")
					.userSearchBase("ou=users")
					.userSearchFilter("(uid={0})")
					.contextSource()
						.ldif("classpath:users.xldif")
						.managerDn("uid=admin,ou=system")
						.managerPassword("secret")
						.port(0)
						.root("dc=springframework,dc=org");
			// @formatter:on
		}

	}

	@Configuration
	@EnableWebSecurity
	static class CustomAuthoritiesPopulatorConfig {

		static LdapAuthoritiesPopulator LAP;

		@Autowired
		void configure(AuthenticationManagerBuilder auth) throws Exception {
			// @formatter:off
			auth
				.ldapAuthentication()
					.userSearchFilter("(uid={0})")
					.ldapAuthoritiesPopulator(LAP);
			// @formatter:on
		}

	}

	@Configuration
	@EnableWebSecurity
	static class PasswordCompareLdapConfig {

		@Autowired
		void configure(AuthenticationManagerBuilder auth) throws Exception {
			// @formatter:off
			auth
				.ldapAuthentication()
					.groupSearchBase("ou=groups")
					.userSearchFilter("(uid={0})")
					.passwordCompare()
						.passwordEncoder(new BCryptPasswordEncoder())
						.passwordAttribute("userPassword");
			// @formatter:on
		}

	}

}
