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

package infra.security.ldap.search;

import javax.naming.directory.SearchControls;

import infra.dao.IncorrectResultSizeDataAccessException;
import infra.util.Assert;
import infra.ldap.core.ContextSource;
import infra.ldap.core.DirContextOperations;
import infra.ldap.core.support.BaseLdapPathContextSource;
import infra.logging.LogMessage;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.core.userdetails.UsernameNotFoundException;
import infra.security.ldap.InfraSecurityLdapTemplate;

/**
 * LdapUserSearch implementation which uses an Ldap filter to locate the user.
 *
 * @author Robert Sanders
 * @author Luke Taylor
 * @see SearchControls
 */
public class FilterBasedLdapUserSearch implements LdapUserSearch {

  private static final Logger logger = LoggerFactory.getLogger(FilterBasedLdapUserSearch.class);

  private final ContextSource contextSource;

  /**
   * The LDAP SearchControls object used for the search. Shared between searches so
   * shouldn't be modified once the bean has been configured.
   */
  private final SearchControls searchControls = new SearchControls();

  /**
   * Context name to search in, relative to the base of the configured ContextSource.
   */
  private final String searchBase;

  /**
   * The filter expression used in the user search. This is an LDAP search filter (as
   * defined in 'RFC 2254') with optional arguments. See the documentation for the
   * <tt>search</tt> methods in {@link javax.naming.directory.DirContext DirContext} for
   * more information.
   *
   * <p>
   * In this case, the username is the only parameter.
   * </p>
   * Possible examples are:
   * <ul>
   * <li>(uid={0}) - this would search for a username match on the uid attribute.</li>
   * </ul>
   */
  private final String searchFilter;

  public FilterBasedLdapUserSearch(String searchBase, String searchFilter, BaseLdapPathContextSource contextSource) {
    Assert.notNull(contextSource, "contextSource is required");
    Assert.notNull(searchFilter, "searchFilter is required");
    Assert.notNull(searchBase, "searchBase must not be null (an empty string is acceptable).");
    this.searchFilter = searchFilter;
    this.contextSource = contextSource;
    this.searchBase = searchBase;
    setSearchSubtree(true);
    if (searchBase.isEmpty()) {
      logger.info(LogMessage.format("Searches will be performed from the root {} since SearchBase not set",
              contextSource.getBaseLdapName()));
    }
  }

  /**
   * Return the LdapUserDetails containing the user's information
   *
   * @param username the username to search for.
   * @return An LdapUserDetails object containing the details of the located user's
   * directory entry
   * @throws UsernameNotFoundException if no matching entry is found.
   */
  @Override
  public DirContextOperations searchForUser(String username) {
    logger.trace("Searching for user '{}', with {}", username, this);
    InfraSecurityLdapTemplate template = new InfraSecurityLdapTemplate(this.contextSource);
    template.setSearchControls(this.searchControls);
    try {
      DirContextOperations operations = template.searchForSingleEntry(this.searchBase, this.searchFilter, new String[] { username });
      logger.debug("Found user '{}', with {}", username, this);
      return operations;
    }
    catch (IncorrectResultSizeDataAccessException ex) {
      if (ex.getActualSize() == 0) {
        throw UsernameNotFoundException.fromUsername(username);
      }
      // Search should never return multiple results if properly configured
      throw ex;
    }
  }

  /**
   * Sets the corresponding property on the {@link SearchControls} instance used in the
   * search.
   *
   * @param deref the derefLinkFlag value as defined in SearchControls..
   */
  public void setDerefLinkFlag(boolean deref) {
    this.searchControls.setDerefLinkFlag(deref);
  }

  /**
   * If true then searches the entire subtree as identified by context, if false (the
   * default) then only searches the level identified by the context.
   *
   * @param searchSubtree true the underlying search controls should be set to
   * SearchControls.SUBTREE_SCOPE rather than SearchControls.ONELEVEL_SCOPE.
   */
  public void setSearchSubtree(boolean searchSubtree) {
    this.searchControls
            .setSearchScope(searchSubtree ? SearchControls.SUBTREE_SCOPE : SearchControls.ONELEVEL_SCOPE);
  }

  /**
   * The time to wait before the search fails; the default is zero, meaning forever.
   *
   * @param searchTimeLimit the time limit for the search (in milliseconds).
   */
  public void setSearchTimeLimit(int searchTimeLimit) {
    this.searchControls.setTimeLimit(searchTimeLimit);
  }

  /**
   * Specifies the attributes that will be returned as part of the search.
   * <p>
   * null indicates that all attributes will be returned. An empty array indicates no
   * attributes are returned.
   *
   * @param attrs An array of attribute names identifying the attributes that will be
   * returned. Can be null.
   */
  public void setReturningAttributes(String[] attrs) {
    this.searchControls.setReturningAttributes(attrs);
  }

  @Override
  public String toString() {
    return "%s [searchFilter=%s; searchBase=%s; scope=%s; searchTimeLimit=%d; derefLinkFlag=%s ]"
            .formatted(getClass().getSimpleName(), this.searchFilter, this.searchBase,
                    (this.searchControls.getSearchScope() != SearchControls.SUBTREE_SCOPE)
                            ? "single-level" : "subtree", this.searchControls.getTimeLimit(), this.searchControls.getDerefLinkFlag());
  }

}
