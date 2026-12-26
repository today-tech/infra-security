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

package infra.security.provisioning;

import org.jspecify.annotations.Nullable;

import java.util.Collection;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;

import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.access.AccessDeniedException;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.CredentialsContainer;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsPasswordService;
import infra.security.core.userdetails.UsernameNotFoundException;
import infra.security.core.userdetails.memory.UserAttribute;
import infra.security.core.userdetails.memory.UserAttributeEditor;

/**
 * Non-persistent implementation of {@code UserDetailsManager} which is backed by an
 * in-memory map.
 * <p>
 * Mainly intended for testing and demonstration purposes, where a full blown persistent
 * system isn't required.
 *
 * @author Luke Taylor
 * @author Andrey Litvitski
 */
public class InMemoryUserDetailsManager implements UserDetailsManager, UserDetailsPasswordService {

  protected final Logger logger = LoggerFactory.getLogger(getClass());

  private final Map<String, MutableUserDetails> users = new HashMap<>();

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
          .getContextHolderStrategy();

  @SuppressWarnings("NullAway.Init")
  private @Nullable AuthenticationManager authenticationManager;

  public InMemoryUserDetailsManager() {
  }

  public InMemoryUserDetailsManager(Collection<UserDetails> users) {
    for (UserDetails user : users) {
      createUser(user);
    }
  }

  public InMemoryUserDetailsManager(UserDetails... users) {
    for (UserDetails user : users) {
      createUser(user);
    }
  }

  public InMemoryUserDetailsManager(Properties users) {
    Enumeration<?> names = users.propertyNames();
    UserAttributeEditor editor = new UserAttributeEditor();
    while (names.hasMoreElements()) {
      String name = (String) names.nextElement();
      editor.setAsText(users.getProperty(name));
      UserAttribute attr = (UserAttribute) editor.getValue();
      Assert.notNull(attr,
              () -> "The entry with username '" + name + "' could not be converted to an UserDetails");
      createUser(createUserDetails(name, attr));
    }
  }

  private User createUserDetails(String name, UserAttribute attr) {
    return new User(name, attr.getPassword(), attr.isEnabled(), true, true, true, attr.getAuthorities());
  }

  @Override
  public void createUser(UserDetails user) {
    Assert.isTrue(!userExists(user.getUsername()), "user should not exist");
    if (user instanceof MutableUserDetails mutable) {
      this.users.put(user.getUsername().toLowerCase(Locale.ROOT), mutable);
    }
    else {
      this.users.put(user.getUsername().toLowerCase(Locale.ROOT), new MutableUser(user));
    }
  }

  @Override
  public void deleteUser(String username) {
    this.users.remove(username.toLowerCase(Locale.ROOT));
  }

  @Override
  public void updateUser(UserDetails user) {
    Assert.isTrue(userExists(user.getUsername()), "user should exist");
    if (user instanceof MutableUserDetails mutable) {
      this.users.put(user.getUsername().toLowerCase(Locale.ROOT), mutable);
    }
    else {
      this.users.put(user.getUsername().toLowerCase(Locale.ROOT), new MutableUser(user));
    }
  }

  @Override
  public boolean userExists(String username) {
    return this.users.containsKey(username.toLowerCase(Locale.ROOT));
  }

  @Override
  public void changePassword(@Nullable String oldPassword, @Nullable String newPassword) {
    Authentication currentUser = this.securityContextHolderStrategy.getContext().getAuthentication();
    if (currentUser == null) {
      // This would indicate bad coding somewhere
      throw new AccessDeniedException(
              "Can't change password as no Authentication object found in context " + "for current user.");
    }
    String username = currentUser.getName();
    this.logger.debug("Changing password for user '{}'", username);
    // If an authentication manager has been set, re-authenticate the user with the
    // supplied password.
    if (this.authenticationManager != null) {
      this.logger.debug("Reauthenticating user '{}' for password change request.", username);
      this.authenticationManager
              .authenticate(UsernamePasswordAuthenticationToken.unauthenticated(username, oldPassword));
    }
    else {
      this.logger.debug("No authentication manager set. Password won't be re-checked.");
    }
    MutableUserDetails user = this.users.get(username);
    Assert.state(user != null, "Current user doesn't exist in database.");
    user.setPassword(newPassword);
  }

  @Override
  public UserDetails updatePassword(UserDetails user, @Nullable String newPassword) {
    String username = user.getUsername();
    MutableUserDetails mutableUser = this.users.get(username.toLowerCase(Locale.ROOT));
    if (mutableUser == null) {
      throw new RuntimeException("user '" + username + "' does not exist");
    }
    mutableUser.setPassword(newPassword);
    return mutableUser;
  }

  @Override
  public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
    UserDetails user = this.users.get(username.toLowerCase(Locale.ROOT));
    if (user == null) {
      throw UsernameNotFoundException.fromUsername(username);
    }
    if (user instanceof CredentialsContainer) {
      return user;
    }
    return new User(user.getUsername(), user.getPassword(), user.isEnabled(), user.isAccountNonExpired(),
            user.isCredentialsNonExpired(), user.isAccountNonLocked(), user.getAuthorities());
  }

  /**
   * Sets the {@link SecurityContextHolderStrategy} to use. The default action is to use
   * the {@link SecurityContextHolderStrategy} stored in {@link SecurityContextHolder}.
   *
   */
  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
    Assert.notNull(securityContextHolderStrategy, "securityContextHolderStrategy is required");
    this.securityContextHolderStrategy = securityContextHolderStrategy;
  }

  public void setAuthenticationManager(AuthenticationManager authenticationManager) {
    this.authenticationManager = authenticationManager;
  }

}
