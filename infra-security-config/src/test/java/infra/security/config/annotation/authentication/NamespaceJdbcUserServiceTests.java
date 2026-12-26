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

package infra.security.config.annotation.authentication;

import javax.sql.DataSource;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.jdbc.datasource.embedded.EmbeddedDatabaseBuilder;
import infra.jdbc.datasource.embedded.EmbeddedDatabaseType;
import infra.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.UserCache;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.jdbc.JdbcDaoImpl;
import infra.security.test.web.servlet.response.SecurityMockMvcResultMatchers;
import infra.test.web.mock.MockMvc;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static infra.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;

/**
 * @author Rob Winch
 */
@ExtendWith(InfraTestContextExtension.class)
public class NamespaceJdbcUserServiceTests {

	public final InfraTestContext spring = new InfraTestContext(this);

	@Autowired
	private MockMvc mockMvc;

	@Test
	public void jdbcUserService() throws Exception {
		this.spring.register(DataSourceConfig.class, JdbcUserServiceConfig.class).autowire();
		SecurityMockMvcResultMatchers.AuthenticatedMatcher user = authenticated().withUsername("user");
		this.mockMvc.perform(formLogin()).andExpect(user);
	}

	@Test
	public void jdbcUserServiceCustom() throws Exception {
		this.spring.register(CustomDataSourceConfig.class, CustomJdbcUserServiceSampleConfig.class).autowire();
		// @formatter:off
		SecurityMockMvcResultMatchers.AuthenticatedMatcher dba = authenticated()
				.withUsername("user")
				.withRoles("DBA", "USER");
		// @formatter:on
		this.mockMvc.perform(formLogin()).andExpect(dba);
	}

	@Configuration
	@EnableWebSecurity
	static class JdbcUserServiceConfig {

		@Autowired
		void configure(AuthenticationManagerBuilder auth, DataSource dataSource) throws Exception {
			// @formatter:off
			auth
				.jdbcAuthentication()
					.withDefaultSchema()
					.withUser(PasswordEncodedUser.user())
					.dataSource(dataSource); // jdbc-user-service@data-source-ref
			// @formatter:on
		}

	}

	@Configuration
	static class DataSourceConfig {

		@Bean
		DataSource dataSource() {
			EmbeddedDatabaseBuilder builder = new EmbeddedDatabaseBuilder();
			return builder.setType(EmbeddedDatabaseType.HSQL).build();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class CustomJdbcUserServiceSampleConfig {

		@Autowired
		void configure(AuthenticationManagerBuilder auth, DataSource dataSource) throws Exception {
			// @formatter:off
			auth
				.jdbcAuthentication()
				// jdbc-user-service@dataSource
				.dataSource(dataSource)
				// jdbc-user-service@cache-ref
				.userCache(new CustomUserCache())
				// jdbc-user-service@users-byusername-query
				.usersByUsernameQuery("select principal,credentials,true from users where principal = ?")
				// jdbc-user-service@authorities-by-username-query
				.authoritiesByUsernameQuery("select principal,role from roles where principal = ?")
				// jdbc-user-service@group-authorities-by-username-query
				.groupAuthoritiesByUsername(JdbcDaoImpl.DEF_GROUP_AUTHORITIES_BY_USERNAME_QUERY)
				// jdbc-user-service@role-prefix
				.rolePrefix("ROLE_");
			// @formatter:on
		}

		static class CustomUserCache implements UserCache {

			@Override
			public UserDetails getUserFromCache(String username) {
				return null;
			}

			@Override
			public void putUserInCache(UserDetails user) {
			}

			@Override
			public void removeUserFromCache(String username) {
			}

		}

	}

	@Configuration
	static class CustomDataSourceConfig {

		@Bean
		DataSource dataSource() {
			EmbeddedDatabaseBuilder builder = new EmbeddedDatabaseBuilder()
				// simulate that the DB already has the schema loaded and users in it
				.addScript("CustomJdbcUserServiceSampleConfig.sql");
			return builder.setType(EmbeddedDatabaseType.HSQL).build();
		}

	}

}
