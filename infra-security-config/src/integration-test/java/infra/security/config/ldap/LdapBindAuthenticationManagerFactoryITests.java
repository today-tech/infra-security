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

package infra.security.config.ldap;

import java.util.Collection;
import java.util.HashSet;
import java.util.Set;

import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.DisposableBean;
import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.ldap.core.DirContextAdapter;
import infra.ldap.core.DirContextOperations;
import infra.ldap.core.support.BaseLdapPathContextSource;
import infra.ldap.core.support.LdapContextSource;
import infra.security.authentication.AuthenticationManager;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.authority.mapping.GrantedAuthoritiesMapper;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.security.ldap.DefaultInfraSecurityContextSource;
import infra.security.ldap.server.UnboundIdContainer;
import infra.security.ldap.userdetails.DefaultLdapAuthoritiesPopulator;
import infra.security.ldap.userdetails.LdapAuthoritiesPopulator;
import infra.security.ldap.userdetails.UserDetailsContextMapper;
import infra.test.web.mock.MockMvc;

import static org.mockito.Mockito.mock;
import static infra.security.test.web.mock.request.SecurityMockMvcRequestBuilders.formLogin;
import static infra.security.test.web.mock.response.SecurityMockMvcResultMatchers.authenticated;

@ExtendWith(InfraTestContextExtension.class)
public class LdapBindAuthenticationManagerFactoryITests {

	public final InfraTestContext context = new InfraTestContext(this);

	@Autowired
	private MockMvc mockMvc;

	@Test
	public void authenticationManagerFactoryWhenFromContextSourceThenAuthenticates() throws Exception {
		this.context.register(FromContextSourceConfig.class).autowire();

		this.mockMvc.perform(formLogin().user("bob").password("bobspassword"))
			.andExpect(authenticated().withUsername("bob"));
	}

	@Test
	public void ldapAuthenticationProviderCustomLdapAuthoritiesPopulator() throws Exception {
		CustomAuthoritiesPopulatorConfig.LAP = new DefaultLdapAuthoritiesPopulator(mock(LdapContextSource.class),
				null) {
			@Override
			protected Set<GrantedAuthority> getAdditionalRoles(DirContextOperations user, String username) {
				return new HashSet<>(AuthorityUtils.createAuthorityList("ROLE_EXTRA"));
			}
		};

		this.context.register(CustomAuthoritiesPopulatorConfig.class).autowire();

		this.mockMvc.perform(formLogin().user("bob").password("bobspassword"))
			.andExpect(authenticated().withRoles("EXTRA"));
	}

	@Test
	public void authenticationManagerFactoryWhenCustomAuthoritiesMapperThenUsed() throws Exception {
		CustomAuthoritiesMapperConfig.AUTHORITIES_MAPPER = ((authorities) -> AuthorityUtils
			.createAuthorityList("ROLE_CUSTOM"));

		this.context.register(CustomAuthoritiesMapperConfig.class).autowire();

		this.mockMvc.perform(formLogin().user("bob").password("bobspassword"))
			.andExpect(authenticated().withRoles("CUSTOM"));
	}

	@Test
	public void authenticationManagerFactoryWhenCustomUserDetailsContextMapperThenUsed() throws Exception {
		CustomUserDetailsContextMapperConfig.CONTEXT_MAPPER = new UserDetailsContextMapper() {
			@Override
			@NullMarked
			public UserDetails mapUserFromContext(DirContextOperations ctx, String username,
					Collection<? extends GrantedAuthority> authorities) {
				return User.withUsername("other").password("password").roles("USER").build();
			}

			@Override
			@NullMarked
			public void mapUserToContext(UserDetails user, DirContextAdapter ctx) {
			}
		};

		this.context.register(CustomUserDetailsContextMapperConfig.class).autowire();

		this.mockMvc.perform(formLogin().user("bob").password("bobspassword"))
			.andExpect(authenticated().withUsername("other"));
	}

	@Test
	public void authenticationManagerFactoryWhenCustomUserDnPatternsThenUsed() throws Exception {
		this.context.register(CustomUserDnPatternsConfig.class).autowire();

		this.mockMvc.perform(formLogin().user("bob").password("bobspassword"))
			.andExpect(authenticated().withUsername("bob"));
	}

	@Test
	public void authenticationManagerFactoryWhenCustomUserSearchThenUsed() throws Exception {
		this.context.register(CustomUserSearchConfig.class).autowire();

		this.mockMvc.perform(formLogin().user("bob").password("bobspassword"))
			.andExpect(authenticated().withUsername("bob"));
	}

	@Test
	public void authenticationManagerWhenSearchingGroupSubtreeThenIncludesNestedGroups() throws Exception {
		this.context.register(GroupSearchConfig.class).autowire();

		this.mockMvc.perform(formLogin().user("otherben").password("otherbenspassword"))
			.andExpect(authenticated().withUsername("otherben").withRoles("DEVELOPERS", "MANAGERS", "SUBMANAGERS"));
	}

	@Configuration(proxyBeanMethods = false)
	static class GroupSearchConfig extends BaseLdapServerConfig {

		@Bean
		AuthenticationManager authenticationManager(BaseLdapPathContextSource contextSource) {
			DefaultLdapAuthoritiesPopulator groups = new DefaultLdapAuthoritiesPopulator(contextSource, "");
			groups.setGroupSearchFilter("(member={0})");
			groups.setSearchSubtree(true);
			LdapBindAuthenticationManagerFactory factory = new LdapBindAuthenticationManagerFactory(contextSource);
			factory.setUserSearchFilter("(uid={0})");
			factory.setLdapAuthoritiesPopulator(groups);
			return factory.createAuthenticationManager();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class FromContextSourceConfig extends BaseLdapServerConfig {

		@Bean
		AuthenticationManager authenticationManager(BaseLdapPathContextSource contextSource) {
			LdapBindAuthenticationManagerFactory factory = new LdapBindAuthenticationManagerFactory(contextSource);
			factory.setUserDnPatterns("uid={0},ou=people");
			return factory.createAuthenticationManager();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class CustomAuthoritiesMapperConfig extends BaseLdapServerConfig {

		static GrantedAuthoritiesMapper AUTHORITIES_MAPPER;

		@Bean
		AuthenticationManager authenticationManager(BaseLdapPathContextSource contextSource) {
			LdapBindAuthenticationManagerFactory factory = new LdapBindAuthenticationManagerFactory(contextSource);
			factory.setUserDnPatterns("uid={0},ou=people");
			factory.setAuthoritiesMapper(AUTHORITIES_MAPPER);
			return factory.createAuthenticationManager();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class CustomAuthoritiesPopulatorConfig extends BaseLdapServerConfig {

		static LdapAuthoritiesPopulator LAP;

		@Bean
		AuthenticationManager authenticationManager(BaseLdapPathContextSource contextSource) {
			LdapBindAuthenticationManagerFactory factory = new LdapBindAuthenticationManagerFactory(contextSource);
			factory.setUserDnPatterns("uid={0},ou=people");
			factory.setLdapAuthoritiesPopulator(LAP);
			return factory.createAuthenticationManager();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class CustomUserDetailsContextMapperConfig extends BaseLdapServerConfig {

		static UserDetailsContextMapper CONTEXT_MAPPER;

		@Bean
		AuthenticationManager authenticationManager(BaseLdapPathContextSource contextSource) {
			LdapBindAuthenticationManagerFactory factory = new LdapBindAuthenticationManagerFactory(contextSource);
			factory.setUserDnPatterns("uid={0},ou=people");
			factory.setUserDetailsContextMapper(CONTEXT_MAPPER);
			return factory.createAuthenticationManager();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class CustomUserDnPatternsConfig extends BaseLdapServerConfig {

		@Bean
		AuthenticationManager authenticationManager(BaseLdapPathContextSource contextSource) {
			LdapBindAuthenticationManagerFactory factory = new LdapBindAuthenticationManagerFactory(contextSource);
			factory.setUserDnPatterns("uid={0},ou=people");
			return factory.createAuthenticationManager();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class CustomUserSearchConfig extends BaseLdapServerConfig {

		@Bean
		AuthenticationManager authenticationManager(BaseLdapPathContextSource contextSource) {
			LdapBindAuthenticationManagerFactory factory = new LdapBindAuthenticationManagerFactory(contextSource);
			factory.setUserSearchFilter("uid={0}");
			factory.setUserSearchBase("ou=people");
			return factory.createAuthenticationManager();
		}

	}

	@Configuration
	@EnableWebSecurity
	abstract static class BaseLdapServerConfig implements DisposableBean {

		private UnboundIdContainer container;

		@Bean
		UnboundIdContainer ldapServer() {
			this.container = new UnboundIdContainer("dc=springframework,dc=org", "classpath:/test-server.ldif");
			this.container.setPort(0);
			return this.container;
		}

		@Bean
		BaseLdapPathContextSource contextSource(UnboundIdContainer container) {
			int port = container.getPort();
			return new DefaultInfraSecurityContextSource("ldap://localhost:" + port + "/dc=springframework,dc=org");
		}

		@Override
		public void destroy() {
			this.container.stop();
		}

	}

}
