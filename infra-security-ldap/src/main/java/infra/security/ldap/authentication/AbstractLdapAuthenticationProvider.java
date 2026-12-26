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

package infra.security.ldap.authentication;

import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.context.MessageSource;
import infra.context.MessageSourceAware;
import infra.context.support.MessageSourceAccessor;
import infra.util.Assert;
import infra.util.StringUtils;

import java.util.Collection;
import java.util.LinkedHashSet;

import infra.ldap.core.DirContextOperations;
import infra.security.authentication.AuthenticationProvider;
import infra.security.authentication.BadCredentialsException;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.GrantedAuthority;
import infra.security.core.InfraSecurityMessageSource;
import infra.security.core.authority.FactorGrantedAuthority;
import infra.security.core.authority.mapping.GrantedAuthoritiesMapper;
import infra.security.core.authority.mapping.NullAuthoritiesMapper;
import infra.security.core.userdetails.UserDetails;
import infra.security.ldap.userdetails.LdapUserDetailsMapper;
import infra.security.ldap.userdetails.UserDetailsContextMapper;

/**
 * Base class for the standard {@code LdapAuthenticationProvider} and the
 * {@code ActiveDirectoryLdapAuthenticationProvider}.
 *
 * @author Luke Taylor
 */
public abstract class AbstractLdapAuthenticationProvider implements AuthenticationProvider, MessageSourceAware {

  private static final String AUTHORITY = FactorGrantedAuthority.PASSWORD_AUTHORITY;

  protected final Logger logger = LoggerFactory.getLogger(getClass());

  protected MessageSourceAccessor messages = InfraSecurityMessageSource.getAccessor();

  private boolean useAuthenticationRequestCredentials = true;

  private GrantedAuthoritiesMapper authoritiesMapper = new NullAuthoritiesMapper();

  protected UserDetailsContextMapper userDetailsContextMapper = new LdapUserDetailsMapper();

  @Override
  public Authentication authenticate(Authentication authentication) throws AuthenticationException {
    Assert.isInstanceOf(UsernamePasswordAuthenticationToken.class, authentication,
            () -> this.messages.getMessage("LdapAuthenticationProvider.onlySupports",
                    "Only UsernamePasswordAuthenticationToken is supported"));
    UsernamePasswordAuthenticationToken userToken = (UsernamePasswordAuthenticationToken) authentication;
    String username = userToken.getName();
    String password = (String) authentication.getCredentials();
    if (StringUtils.isEmpty(username)) {
      throw new BadCredentialsException(
              this.messages.getMessage("LdapAuthenticationProvider.emptyUsername", "Empty Username"));
    }
    if (StringUtils.isEmpty(password)) {
      throw new BadCredentialsException(
              this.messages.getMessage("AbstractLdapAuthenticationProvider.emptyPassword", "Empty Password"));
    }
    Assert.notNull(password, "Null password was supplied in authentication token");
    DirContextOperations userData = doAuthentication(userToken);
    UserDetails user = this.userDetailsContextMapper.mapUserFromContext(userData, authentication.getName(),
            loadUserAuthorities(userData, authentication.getName(), password));
    return createSuccessfulAuthentication(userToken, user);
  }

  protected abstract DirContextOperations doAuthentication(UsernamePasswordAuthenticationToken auth);

  protected abstract Collection<? extends GrantedAuthority> loadUserAuthorities(DirContextOperations userData,
          String username, String password);

  /**
   * Creates the final {@code Authentication} object which will be returned from the
   * {@code authenticate} method.
   *
   * @param authentication the original authentication request token
   * @param user the <tt>UserDetails</tt> instance returned by the configured
   * <tt>UserDetailsContextMapper</tt>.
   * @return the Authentication object for the fully authenticated user.
   */
  protected Authentication createSuccessfulAuthentication(UsernamePasswordAuthenticationToken authentication,
          UserDetails user) {
    Object password = this.useAuthenticationRequestCredentials ? authentication.getCredentials()
            : user.getPassword();
    Collection<GrantedAuthority> authorities = new LinkedHashSet<>(
            this.authoritiesMapper.mapAuthorities(user.getAuthorities()));
    authorities.add(FactorGrantedAuthority.fromAuthority(AUTHORITY));
    UsernamePasswordAuthenticationToken result = UsernamePasswordAuthenticationToken.authenticated(user, password,
            authorities);
    result.setDetails(authentication.getDetails());
    this.logger.debug("Authenticated user");
    return result;
  }

  @Override
  public boolean supports(Class<?> authentication) {
    return UsernamePasswordAuthenticationToken.class.isAssignableFrom(authentication);
  }

  /**
   * Determines whether the supplied password will be used as the credentials in the
   * successful authentication token. If set to false, then the password will be
   * obtained from the UserDetails object created by the configured
   * {@code UserDetailsContextMapper}. Often it will not be possible to read the
   * password from the directory, so defaults to true.
   *
   * @param useAuthenticationRequestCredentials whether to use the credentials in the
   * authentication request
   */
  public void setUseAuthenticationRequestCredentials(boolean useAuthenticationRequestCredentials) {
    this.useAuthenticationRequestCredentials = useAuthenticationRequestCredentials;
  }

  @Override
  public void setMessageSource(MessageSource messageSource) {
    this.messages = new MessageSourceAccessor(messageSource);
  }

  /**
   * Sets the {@link GrantedAuthoritiesMapper} used for converting the authorities
   * loaded from storage to a new set of authorities which will be associated to the
   * {@link UsernamePasswordAuthenticationToken}. If not set, defaults to a
   * {@link NullAuthoritiesMapper}.
   *
   * @param authoritiesMapper the {@link GrantedAuthoritiesMapper} used for mapping the
   * user's authorities
   */
  public void setAuthoritiesMapper(GrantedAuthoritiesMapper authoritiesMapper) {
    this.authoritiesMapper = authoritiesMapper;
  }

  /**
   * Allows a custom strategy to be used for creating the <tt>UserDetails</tt> which
   * will be stored as the principal in the <tt>Authentication</tt> returned by the
   * {@link #createSuccessfulAuthentication(UsernamePasswordAuthenticationToken, UserDetails)}
   * method.
   *
   * @param userDetailsContextMapper the strategy instance. If not set, defaults to a
   * simple <tt>LdapUserDetailsMapper</tt>.
   */
  public void setUserDetailsContextMapper(UserDetailsContextMapper userDetailsContextMapper) {
    Assert.notNull(userDetailsContextMapper, "UserDetailsContextMapper is required");
    this.userDetailsContextMapper = userDetailsContextMapper;
  }

  /**
   * Provides access to the injected {@code UserDetailsContextMapper} strategy for use
   * by subclasses.
   */
  protected UserDetailsContextMapper getUserDetailsContextMapper() {
    return this.userDetailsContextMapper;
  }

}
